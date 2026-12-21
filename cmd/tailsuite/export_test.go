package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// tinyProject is a complete project with no tofu/ yet and no tagged
// devices, so `export tofu` can default its destination to the source.
func tinyProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"policy.hujson": "// Synthetic.\n{\"grants\": [], \"tagOwners\": {}}\n",
		"lab.yaml":      "version: 1\ndevices:\n  laptop: { user: alice@example.com, os: linux }\nprofiles:\n  default: { engine: headscale }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func dirEntries(t *testing.T, dir string) []string {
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

func snapshotDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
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
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExportTofuWritesFreshDestination(t *testing.T) {
	source := initProject(t)
	before := snapshotDir(t, source)
	dest := t.TempDir()
	code, out, errOut := runCmd(t, "export", "tofu", "--dir", source, dest)
	if code != 0 {
		t.Fatalf("export tofu: exit %d: %s", code, errOut)
	}
	want := "Wrote tofu/" + tofu.ModuleFile + " and tofu/" + tofu.ValuesFile + " to " + dest + " (4 devices, 2 tagged).\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q", errOut)
	}
	if got := dirEntries(t, dest); !slices.Equal(got, []string{"tofu"}) {
		t.Errorf("dest entries = %q, want only tofu", got)
	}
	if got := dirEntries(t, filepath.Join(dest, "tofu")); !slices.Equal(got, []string{tofu.ValuesFile, tofu.ModuleFile}) {
		t.Errorf("tofu entries = %q", got)
	}
	module, err := os.ReadFile(filepath.Join(dest, "tofu", tofu.ModuleFile))
	if err != nil || !bytes.Equal(module, tofu.Current().Module) {
		t.Errorf("module = %v, current", err)
	}
	values, err := os.ReadFile(filepath.Join(dest, "tofu", tofu.ValuesFile))
	if err != nil || !strings.Contains(string(values), `tags = ["tag:db"]`) || strings.Contains(string(values), "laptop") {
		t.Errorf("values = %s, err %v", values, err)
	}
	if problems := tofu.CheckProject(filepath.Join(dest, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject: %q", problems)
	}
	if after := snapshotDir(t, source); !reflect.DeepEqual(after, before) {
		t.Error("export changed the source project")
	}
	if _, err := os.Stat(filepath.Join(dest, stateDir)); err == nil {
		t.Error("export left .tailsuite")
	}
}

func TestExportTofuDefaultsDestinationToSource(t *testing.T) {
	dir := tinyProject(t)
	code, out, errOut := runCmd(t, "export", "tofu", "--dir", dir)
	if code != 0 {
		t.Fatalf("export tofu: exit %d: %s", code, errOut)
	}
	if want := "Wrote tofu/" + tofu.ModuleFile + " and tofu/" + tofu.ValuesFile + " to " + dir + " (1 devices, 0 tagged).\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	values, err := os.ReadFile(filepath.Join(dir, "tofu", tofu.ValuesFile))
	if err != nil || !strings.Contains(string(values), "devices = {}") {
		t.Errorf("values = %q, err %v", values, err)
	}
	if problems := tofu.CheckProject(filepath.Join(dir, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject: %q", problems)
	}
	if got := dirEntries(t, dir); !slices.Equal(got, []string{"lab.yaml", "policy.hujson", "tofu"}) {
		t.Errorf("source entries = %q", got)
	}
}

func TestExportTofuRefusals(t *testing.T) {
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	source := initProject(t)
	dest := t.TempDir()
	missing := filepath.Join(t.TempDir(), "no-such")

	// Existing targets in the source/default destination refuse without --force.
	before := snapshotDir(t, source)
	code, out, errOut := runCmd(t, "export", "tofu", "--dir", source)
	if code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "tofu/"+tofu.ModuleFile) || !strings.Contains(errOut, "tofu/"+tofu.ValuesFile) || !strings.Contains(errOut, "--force") {
		t.Errorf("export over source's tofu/: exit %d, out %q, err %q", code, out, errOut)
	}
	if !reflect.DeepEqual(snapshotDir(t, source), before) {
		t.Error("a refused export changed the source's tofu/")
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no subcommand", []string{"export"}, "say what to export"},
		{"unknown subcommand", []string{"export", "tests"}, "say what to export"},
		{"no project", []string{"export", "tofu", "--dir", missing, dest}, "no tailsuite project"},
		{"missing dest", []string{"export", "tofu", "--dir", source, missing}, missing},
		{"extra argument", []string{"export", "tofu", "--dir", source, dest, "extra"}, "unexpected argument"},
		{"unknown flag", []string{"export", "tofu", "--no-such-flag"}, "no-such-flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCmd(t, tc.args...)
			if code != exitCouldNotRun || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d containing %q", code, out, errOut, exitCouldNotRun, tc.want)
			}
		})
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("export created a missing destination")
	}

	// A partial project names the missing file.
	partial := initProject(t)
	if err := os.Remove(filepath.Join(partial, "policy.hujson")); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCmd(t, "export", "tofu", "--dir", partial, dest); code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "policy.hujson") || strings.Contains(errOut, "no tailsuite project") {
		t.Errorf("partial project: exit %d, out %q, err %q", code, out, errOut)
	}

	// A project that doesn't load names its file and writes nothing.
	invalid := initProject(t)
	if err := os.WriteFile(filepath.Join(invalid, "tofu", tofu.ValuesFile), []byte("devices = {\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := t.TempDir()
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", invalid, fresh); code != exitCouldNotRun || !strings.Contains(errOut, tofu.ValuesFile) {
		t.Errorf("invalid project: exit %d, err %q", code, errOut)
	}
	if got := dirEntries(t, fresh); len(got) != 0 {
		t.Errorf("a refused export left %q", got)
	}

	// Destination is a file.
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", source, file); code != exitCouldNotRun || !strings.Contains(errOut, "isn't a directory") {
		t.Errorf("file dest: exit %d, err %q", code, errOut)
	}

	// Existing targets are replaced only with --force.
	existing := t.TempDir()
	if err := os.Mkdir(filepath.Join(existing, "tofu"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{tofu.ModuleFile, tofu.ValuesFile} {
		if err := os.WriteFile(filepath.Join(existing, "tofu", name), []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", source, existing); code != exitCouldNotRun || !strings.Contains(errOut, "--force") {
		t.Errorf("existing targets without --force: exit %d, err %q", code, errOut)
	}
	if code, out, errOut := runCmd(t, "export", "tofu", "--dir", source, "--force", existing); code != 0 || !strings.Contains(out, "Wrote") {
		t.Errorf("existing targets with --force: exit %d, out %q, err %q", code, out, errOut)
	}
	if problems := tofu.CheckProject(filepath.Join(existing, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject after --force: %q", problems)
	}

	// Another entry in tofu/ is refused even with --force.
	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(other, "tofu"), 0o750); err != nil {
		t.Fatal(err)
	}
	mainTF := filepath.Join(other, "tofu", "main.tf")
	if err := os.WriteFile(mainTF, []byte("resource \"x\" \"y\" {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", source, "--force", other); code != exitCouldNotRun || !strings.Contains(errOut, "main.tf") {
		t.Errorf("another tofu entry with --force: exit %d, err %q", code, errOut)
	}
	if b, _ := os.ReadFile(mainTF); string(b) != "resource \"x\" \"y\" {}\n" {
		t.Error("export touched main.tf")
	}
	if got := dirEntries(t, filepath.Join(other, "tofu")); !slices.Equal(got, []string{"main.tf"}) {
		t.Errorf("tofu entries after refusal = %q", got)
	}

	// -h prints the command's flags and exits 0.
	if code, out, errOut := runCmd(t, "export", "tofu", "-h"); code != 0 || !strings.Contains(errOut, "Usage of tailsuite export tofu") || !strings.Contains(errOut, "-force") || out != "" {
		t.Errorf("export tofu -h: exit %d, out %q, err %q", code, out, errOut)
	}
}
