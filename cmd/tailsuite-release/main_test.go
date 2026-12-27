package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/release"
)

const testTag = "v1.2.3"
const testCommit = "0123456789abcdef0123456789abcdef01234567"
const testDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func testChecksums(t *testing.T) []byte {
	t.Helper()
	var b strings.Builder
	for _, p := range release.Platforms {
		name, err := release.ArchiveName("1.2.3", p.OS, p.Arch)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(name))
		b.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	return []byte(b.String())
}

func call(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRenderCommands(t *testing.T) {
	dir := t.TempDir()
	sums := testChecksums(t)
	checksums := filepath.Join(dir, "checksums.txt")
	writeTestFile(t, checksums, sums)
	template := filepath.Join(dir, "install.sh.in")
	writeTestFile(t, template, []byte("#!/bin/sh\nVERSION=\""+release.InstallScriptVersionMarker+"\"\n"))

	script := filepath.Join(dir, "install.sh")
	if code, _, errOut := call(t, "install-script", "--version", testTag, "--template", template, "--out", script); code != 0 {
		t.Fatalf("install-script: exit %d: %s", code, errOut)
	}
	b, err := os.ReadFile(script)
	if err != nil || !strings.Contains(string(b), `VERSION="v1.2.3"`) {
		t.Errorf("install script = %q, %v", b, err)
	}
	if fi, err := os.Stat(script); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("install script mode = %v, %v", fi, err)
	}

	workflow := filepath.Join(dir, "tailsuite-pr.yml")
	workflowTemplate := filepath.Join("..", "..", "action", "tailsuite-pr.yml.in")
	if code, _, errOut := call(t, "user-workflow", "--version", testTag, "--commit", testCommit, "--template", workflowTemplate, "--out", workflow); code != 0 {
		t.Fatalf("user-workflow: exit %d: %s", code, errOut)
	}
	if b, err := os.ReadFile(workflow); err != nil || !strings.Contains(string(b), "tailsuite/action@"+testCommit+" # "+testTag+"\n") {
		t.Errorf("workflow file = %q, %v", b, err)
	}
	if code, _, _ := call(t, "user-workflow", "--version", testTag, "--template", workflowTemplate, "--out", workflow); code != 1 {
		t.Errorf("user-workflow with no commit: exit %d, want 1", code)
	}

	formula := filepath.Join(dir, "Formula", "tailsuite.rb")
	if code, _, errOut := call(t, "formula", "--version", testTag, "--checksums", checksums, "--out", formula); code != 0 {
		t.Fatalf("formula: exit %d: %s", code, errOut)
	}
	fb, err := os.ReadFile(formula)
	if err != nil || !strings.Contains(string(fb), "tailsuite_1.2.3_linux_amd64.tar.gz") {
		t.Errorf("formula = %q, %v", fb, err)
	}
	if code, _, errOut := call(t, "check-formula", "--version", testTag, "--checksums", checksums, "--formula", formula); code != 0 {
		t.Errorf("check-formula: exit %d: %s", code, errOut)
	}
	writeTestFile(t, formula, []byte("class Tailsuite < Formula\nend\n"))
	if code, _, _ := call(t, "check-formula", "--version", testTag, "--checksums", checksums, "--formula", formula); code != 1 {
		t.Errorf("check-formula on wrong formula: exit %d, want 1", code)
	}

	digests := filepath.Join(dir, "digests.txt")
	if code, _, errOut := call(t, "digests", "--version", testTag, "--digest", testDigest, "--out", digests); code != 0 {
		t.Fatalf("digests: exit %d: %s", code, errOut)
	}
	db, _ := os.ReadFile(digests)
	if string(db) != release.Image+"@"+testDigest+"\n" {
		t.Errorf("digests = %q", db)
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{
			"release provenance",
			[]string{"provenance", "--version", testTag, "--commit", testCommit, "--run-id", "123", "--checksums", checksums, "--out", filepath.Join(dir, "release.json")},
			`"run_id": "123"`,
		},
		{
			"blob provenance",
			[]string{"provenance", "--version", testTag, "--commit", testCommit, "--run-id", "123", "--blob", checksums, "--out", filepath.Join(dir, "blob.json")},
			`"uri": "https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/checksums.txt"`,
		},
		{
			"image provenance",
			[]string{"provenance", "--version", testTag, "--commit", testCommit, "--run-id", "123", "--image-digest", testDigest, "--out", filepath.Join(dir, "image.json")},
			`"uri": "ghcr.io/bulkhead-labs/tailsuite@` + testDigest + `"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, _, errOut := call(t, tc.args...); code != 0 {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			pred, err := os.ReadFile(tc.args[len(tc.args)-1])
			if err != nil || !strings.Contains(string(pred), tc.want) {
				t.Errorf("predicate = %q, %v, want %q", pred, err, tc.want)
			}
		})
	}
	if code, _, _ := call(t, "provenance", "--version", testTag, "--commit", testCommit, "--run-id", "1",
		"--checksums", checksums, "--blob", checksums, "--out", filepath.Join(dir, "bad.json")); code != 1 {
		t.Errorf("provenance with two modes: exit %d, want 1", code)
	}
}

func TestCheckDistAndReleaseAssetsCommands(t *testing.T) {
	dir := t.TempDir()
	version := "1.2.3"
	files, err := release.DistFiles(version, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		writeTestFile(t, filepath.Join(dir, name), []byte(name))
	}
	if code, out, errOut := call(t, "check-dist", "--version", version, "--dist", dir, "--signed"); code != 0 || !strings.Contains(out, "signed release") {
		t.Errorf("check-dist: exit %d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := call(t, "check-dist", "--version", version, "--dist", dir); code != 0 {
		t.Errorf("check-dist snapshot: exit %d", code)
	}
	if err := os.Remove(filepath.Join(dir, "checksums.txt")); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := call(t, "check-dist", "--version", version, "--dist", dir, "--signed"); code != 1 || !strings.Contains(errOut, "checksums.txt") {
		t.Errorf("check-dist on missing file: exit %d, %q", code, errOut)
	}
	writeTestFile(t, filepath.Join(dir, "checksums.txt"), []byte("x"))
	code, out, errOut := call(t, "release-assets", "--version", testTag, "--dist", dir)
	if code != 0 {
		t.Fatalf("release-assets: exit %d: %s", code, errOut)
	}
	got := strings.Fields(out)
	if !slices.Equal(got, files) {
		t.Errorf("release-assets = %v, want %v", got, files)
	}
}

func TestUsageAndErrors(t *testing.T) {
	if code, out, _ := call(t, "help"); code != 0 || !strings.Contains(out, "install-script") {
		t.Errorf("help: exit %d out=%q", code, out)
	}
	if code, _, _ := call(t); code != 2 {
		t.Errorf("no args: exit %d, want 2", code)
	}
	if code, _, errOut := call(t, "nope"); code != 1 || !strings.Contains(errOut, "unknown command") {
		t.Errorf("unknown command: exit %d, %q", code, errOut)
	}
	if code, _, _ := call(t, "formula"); code != 1 {
		t.Errorf("formula missing flags: exit %d, want 1", code)
	}
	if code, _, _ := call(t, "check-dist", "--version", "1.2.3", "--dist", t.TempDir(), "--extra"); code != 1 {
		t.Errorf("unexpected arg: exit %d, want 1", code)
	}
	code, out, errOut := call(t, "asset-names", "--version", testTag)
	if code != 0 || !strings.Contains(out, "checksums.txt\n") || !strings.Contains(out, "tailsuite_1.2.3_darwin_arm64.tar.gz.sbom.json\n") {
		t.Errorf("asset-names: exit %d out=%q err=%q", code, out, errOut)
	}
}
