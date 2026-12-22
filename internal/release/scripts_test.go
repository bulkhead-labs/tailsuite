package release

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestShippedTofuScript(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "shipped-tofu.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "internal", "tofu", "shipped", "current")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"tailsuite.tf": "module", ".terraform.lock.hcl": "lock"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runScript := func(args ...string) (string, error) {
		cmd := exec.CommandContext(context.Background(), "sh", append([]string{script}, args...)...) //nolint:gosec // G204: the repository's own test script
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// A snapshot embeds current/ only.
	if out, err := runScript("true", "v1.2.3"); err != nil {
		t.Fatalf("snapshot hook failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "internal", "tofu", "shipped", "v1.2.3")); err == nil {
		t.Error("snapshot hook copied shipped/v1.2.3")
	}

	// A release tag copies both files.
	if out, err := runScript("false", "v1.2.3"); err != nil {
		t.Fatalf("release hook failed: %v\n%s", err, out)
	}
	dst := filepath.Join(dir, "internal", "tofu", "shipped", "v1.2.3")
	for name, want := range map[string]string{"tailsuite.tf": "module", ".terraform.lock.hcl": "lock"} {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}

	// Bad or unsafe tags are refused and write nothing.
	for _, tag := range []string{"1.2.3", "v1.2.3/../../x", "v1.2.3;rm"} {
		if out, err := runScript("false", tag); err == nil {
			t.Errorf("tag %q was accepted: %s", tag, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "internal", "tofu", "shipped", "1.2.3")); err == nil {
		t.Error("a bad tag wrote shipped/1.2.3")
	}
}
