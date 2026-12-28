package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func fakeSum(name string) string {
	s := sha256.Sum256([]byte(name))
	return hex.EncodeToString(s[:])
}

func testChecksums(t *testing.T, tag string) []byte {
	t.Helper()
	version, err := ArchiveVersion(tag)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, p := range Platforms {
		name, err := ArchiveName(version, p.OS, p.Arch)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(fakeSum(name) + "  " + name + "\n")
		b.WriteString(fakeSum(name+".sbom.json") + "  " + name + ".sbom.json\n")
	}
	return []byte(b.String())
}

func TestTagsAndNames(t *testing.T) {
	for _, ok := range []string{"v0.1.0", "v10.20.30"} {
		if err := ValidateTag(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1.2.3", "v1.2", "v1.2.3-rc1", "v1.2.3/../../x", "v 1.2.3"} {
		if err := ValidateTag(bad); err == nil {
			t.Errorf("ValidateTag(%q) succeeded", bad)
		}
	}
	if got, err := ArchiveVersion("v1.2.3"); err != nil || got != "1.2.3" {
		t.Errorf("ArchiveVersion = %q, %v", got, err)
	}
	if _, err := ArchiveVersion("1.2.3"); err == nil {
		t.Error("ArchiveVersion accepted a tag without v")
	}
	if got, err := ArchiveName("1.2.3", "darwin", "arm64"); err != nil || got != "tailsuite_1.2.3_darwin_arm64.tar.gz" {
		t.Errorf("ArchiveName = %q, %v", got, err)
	}
	if got, err := ArchiveName("0.0.0-snapshot-1767297", "linux", "amd64"); err != nil || got != "tailsuite_0.0.0-snapshot-1767297_linux_amd64.tar.gz" {
		t.Errorf("snapshot ArchiveName = %q, %v", got, err)
	}
	if _, err := ArchiveName("1.2.3", "windows", "amd64"); err == nil {
		t.Error("ArchiveName accepted windows")
	}
	if _, err := ArchiveName("1.2.3", "linux", "riscv64"); err == nil {
		t.Error("ArchiveName accepted riscv64")
	}
	if _, err := ArchiveName("../1.2.3", "linux", "amd64"); err == nil {
		t.Error("ArchiveName accepted a traversal version")
	}
	if got := WorkflowIdentity("v1.2.3"); got != "https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/v1.2.3" {
		t.Errorf("WorkflowIdentity = %q", got)
	}
}

func TestParseChecksums(t *testing.T) {
	valid := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  one.tar.gz\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  two.tar.gz\n")
	got, err := ParseChecksums(valid)
	if err != nil || got["one.tar.gz"] != strings.Repeat("a", 64) || len(got) != 2 {
		t.Fatalf("ParseChecksums = %v, %v", got, err)
	}
	for name, data := range map[string]string{
		"empty":        "",
		"short hash":   "abc  one.tar.gz\n",
		"upper hash":   strings.Repeat("A", 64) + "  one.tar.gz\n",
		"bad line":     strings.Repeat("a", 64) + "\n",
		"three fields": strings.Repeat("a", 64) + "  one.tar.gz extra\n",
		"path":         strings.Repeat("a", 64) + "  dir/one.tar.gz\n",
		"traversal":    strings.Repeat("a", 64) + "  ../one.tar.gz\n",
		"hidden":       strings.Repeat("a", 64) + "  .one.tar.gz\n",
		"duplicate":    strings.Repeat("a", 64) + "  one.tar.gz\n" + strings.Repeat("b", 64) + "  one.tar.gz\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseChecksums([]byte(data)); err == nil {
				t.Errorf("ParseChecksums accepted %q", data)
			}
		})
	}
}

func TestRenderInstallScript(t *testing.T) {
	tmpl := []byte("#!/bin/sh\nVERSION=\"" + InstallScriptVersionMarker + "\"\nprintf '%s\\n' \"$VERSION\"\n")
	out, err := RenderInstallScript(tmpl, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `VERSION="v1.2.3"`) || strings.Contains(string(out), InstallScriptVersionMarker) {
		t.Errorf("rendered script = %q", out)
	}
	for name, bad := range map[string]struct {
		tmpl []byte
		tag  string
	}{
		"no marker":   {[]byte("VERSION=dev\n"), "v1.2.3"},
		"two markers": {[]byte(InstallScriptVersionMarker + InstallScriptVersionMarker), "v1.2.3"},
		"not a tag":   {tmpl, "1.2.3"},
		"prerelease":  {tmpl, "v1.2.3-rc1"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := RenderInstallScript(bad.tmpl, bad.tag); err == nil {
				t.Error("RenderInstallScript succeeded")
			}
		})
	}
}

func TestRenderUserWorkflow(t *testing.T) {
	template, err := os.ReadFile(filepath.Join("..", "..", "action", "tailsuite-pr.yml.in"))
	if err != nil {
		t.Fatal(err)
	}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	out, err := RenderUserWorkflow(template, "v1.2.3", commit)
	if err != nil {
		t.Fatal(err)
	}
	if want := "- uses: bulkhead-labs/tailsuite/action@" + commit + " # v1.2.3\n"; strings.Count(string(out), want) != 1 {
		t.Errorf("no line %q in\n%s", want, out)
	}
	if strings.Contains(string(out), "TAILSUITE_") {
		t.Errorf("a marker is left:\n%s", out)
	}
	for name, c := range map[string]struct{ template, tag, commit string }{
		"no v":           {string(template), "1.2.3", commit},
		"latest":         {string(template), "latest", commit},
		"a branch":       {string(template), "v1.2.3", "main"},
		"a short commit": {string(template), "v1.2.3", commit[:12]},
		"no marker":      {"name: x\n", "v1.2.3", commit},
		"two uses":       {string(template) + string(template), "v1.2.3", commit},
		"another marker": {string(template) + "# " + WorkflowCommitMarker + "\n", "v1.2.3", commit},
	} {
		if out, err := RenderUserWorkflow([]byte(c.template), c.tag, c.commit); err == nil {
			t.Errorf("%s: rendered\n%s", name, out)
		}
	}
}

func TestRenderFormula(t *testing.T) {
	tag := "v1.2.3"
	sums := testChecksums(t, tag)
	formula, err := RenderFormula(tag, sums)
	if err != nil {
		t.Fatal(err)
	}
	text := string(formula)
	for _, want := range []string{
		"class Tailsuite < Formula",
		`version "1.2.3"`,
		`license "Apache-2.0"`,
		`url "https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/tailsuite_1.2.3_darwin_arm64.tar.gz"`,
		`sha256 "` + fakeSum("tailsuite_1.2.3_darwin_arm64.tar.gz") + `"`,
		`url "https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/tailsuite_1.2.3_darwin_amd64.tar.gz"`,
		`url "https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/tailsuite_1.2.3_linux_arm64.tar.gz"`,
		`sha256 "` + fakeSum("tailsuite_1.2.3_linux_amd64.tar.gz") + `"`,
		"on_macos do", "on_linux do", "on_arm do", "on_intel do",
		`bin.install "tailsuite"`,
		`output = shell_output("#{bin}/tailsuite version")`,
		`assert_match "tailsuite v#{version} ", output`,
		`assert_match "node agent: linux/amd64, linux/arm64", output`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("formula missing %q:\n%s", want, text)
		}
	}
	if !strings.HasSuffix(text, "end\n") {
		t.Errorf("formula does not end with a newline: %q", text[len(text)-10:])
	}
	// The linux/amd64 sha must belong to the linux archive, not another one.
	if strings.Contains(text, "linux_amd64.tar.gz\"\n      sha256 \""+fakeSum("tailsuite_1.2.3_linux_arm64.tar.gz")) {
		t.Error("formula paired the wrong checksum with linux/amd64")
	}
	if _, err := RenderFormula("1.2.3", sums); err == nil {
		t.Error("RenderFormula accepted a tag without v")
	}
	// Drop one archive from checksums.
	lines := strings.Split(string(sums), "\n")
	var kept []string
	for _, l := range lines {
		if !strings.Contains(l, "tailsuite_1.2.3_linux_amd64.tar.gz") {
			kept = append(kept, l)
		}
	}
	if _, err := RenderFormula(tag, []byte(strings.Join(kept, "\n"))); err == nil || !strings.Contains(err.Error(), "linux_amd64") {
		t.Errorf("missing archive error = %v", err)
	}
	if _, err := RenderFormula(tag, []byte("not checksums\n")); err == nil {
		t.Error("RenderFormula accepted malformed checksums")
	}
}

func TestRenderProvenance(t *testing.T) {
	tag := "v1.2.3"
	subjects, err := SubjectsFromChecksums(testChecksums(t, tag))
	if err != nil {
		t.Fatal(err)
	}
	pred, err := RenderProvenance(Provenance{Tag: tag, Commit: testCommit, RunID: "987654321", Subjects: subjects})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(pred, &got); err != nil {
		t.Fatalf("provenance is not JSON: %v\n%s", err, pred)
	}
	bd := got["buildDefinition"].(map[string]any)
	if bd["buildType"] != RepositoryURL+"/"+WorkflowFile+"@v1" {
		t.Errorf("buildType = %v", bd["buildType"])
	}
	ext := bd["externalParameters"].(map[string]any)
	for k, want := range map[string]string{
		"repository": Repository,
		"workflow":   WorkflowFile,
		"ref":        "refs/tags/" + tag,
		"tag":        tag,
	} {
		if ext[k] != want {
			t.Errorf("externalParameters[%s] = %v, want %s", k, ext[k], want)
		}
	}
	gh := bd["internalParameters"].(map[string]any)["github"].(map[string]any)
	for k, want := range map[string]string{
		"event_name": "push",
		"repository": Repository,
		"workflow":   WorkflowFile,
		"ref":        "refs/tags/" + tag,
		"sha":        testCommit,
		"run_id":     "987654321",
		"tag":        tag,
	} {
		if gh[k] != want {
			t.Errorf("github[%s] = %v, want %s", k, gh[k], want)
		}
	}
	rd := got["runDetails"].(map[string]any)
	if id := rd["builder"].(map[string]any)["id"]; id != WorkflowIdentity(tag) {
		t.Errorf("builder id = %v", id)
	}
	if id := rd["metadata"].(map[string]any)["invocationId"]; id != RepositoryURL+"/actions/runs/987654321" {
		t.Errorf("invocationId = %v", id)
	}
	deps := bd["resolvedDependencies"].([]any)
	if len(deps) != 1+len(subjects) {
		t.Fatalf("resolvedDependencies has %d entries, want %d", len(deps), 1+len(subjects))
	}
	first := deps[0].(map[string]any)
	if first["uri"] != "git+"+RepositoryURL+"@refs/tags/"+tag || first["digest"].(map[string]any)["gitCommit"] != testCommit {
		t.Errorf("source dependency = %v", first)
	}
	found := map[string]string{}
	for _, d := range deps[1:] {
		m := d.(map[string]any)
		uri := m["uri"].(string)
		name := uri[strings.LastIndex(uri, "/")+1:]
		found[name] = m["digest"].(map[string]any)["sha256"].(string)
	}
	for _, s := range subjects {
		if found[s.Name] != s.SHA256 {
			t.Errorf("subject %s digest = %q, want %s", s.Name, found[s.Name], s.SHA256)
		}
	}
	again, err := RenderProvenance(Provenance{Tag: tag, Commit: testCommit, RunID: "987654321", Subjects: subjects})
	if err != nil || string(again) != string(pred) {
		t.Error("RenderProvenance is not deterministic")
	}

	// The image subject uses its registry reference as URI.
	img, err := ImageSubject("sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	ipred, err := RenderProvenance(Provenance{Tag: tag, Commit: testCommit, RunID: "1", Subjects: []Subject{img}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ipred), `"uri": "`+Image+`@sha256:`+strings.Repeat("a", 64)+`"`) {
		t.Errorf("image provenance lacks image URI:\n%s", ipred)
	}

	for name, p := range map[string]Provenance{
		"bad tag":      {Tag: "1.2.3", Commit: testCommit, RunID: "1", Subjects: subjects},
		"short commit": {Tag: tag, Commit: "abc", RunID: "1", Subjects: subjects},
		"bad run id":   {Tag: tag, Commit: testCommit, RunID: "run-1", Subjects: subjects},
		"no subjects":  {Tag: tag, Commit: testCommit, RunID: "1"},
		"bad subject":  {Tag: tag, Commit: testCommit, RunID: "1", Subjects: []Subject{{Name: "../x", SHA256: strings.Repeat("a", 64)}}},
		"bad hash":     {Tag: tag, Commit: testCommit, RunID: "1", Subjects: []Subject{{Name: "x", SHA256: "abc"}}},
		"duplicate":    {Tag: tag, Commit: testCommit, RunID: "1", Subjects: []Subject{{Name: "x", SHA256: strings.Repeat("a", 64)}, {Name: "x", SHA256: strings.Repeat("b", 64)}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := RenderProvenance(p); err == nil {
				t.Error("RenderProvenance succeeded")
			}
		})
	}
	for _, bad := range []string{"", "sha256:abc", "sha512:" + strings.Repeat("a", 64)} {
		if _, err := ImageSubject(bad); err == nil {
			t.Errorf("ImageSubject(%q) succeeded", bad)
		}
	}
}

func TestDigests(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	out, err := RenderDigests("v1.2.3", digest)
	if err != nil {
		t.Fatal(err)
	}
	want := Image + "@" + digest + "\n"
	if string(out) != want {
		t.Errorf("RenderDigests = %q, want %q", out, want)
	}
	got, err := ParseDigests(out)
	if err != nil || got != digest {
		t.Errorf("ParseDigests = %q, %v", got, err)
	}
	if _, err := RenderDigests("1.2.3", digest); err == nil {
		t.Error("RenderDigests accepted bad tag")
	}
	if _, err := RenderDigests("v1.2.3", "sha256:abc"); err == nil {
		t.Error("RenderDigests accepted bad digest")
	}
	for _, bad := range []string{"", Image + "@sha256:abc\n", "other/image@" + digest + "\n", Image + "@" + digest + "\n" + Image + "@" + digest + "\n"} {
		if _, err := ParseDigests([]byte(bad)); err == nil {
			t.Errorf("ParseDigests accepted %q", bad)
		}
	}
}

func TestCheckDistAndAssets(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"tailsuite_1.2.3_linux_amd64.tar.gz", "checksums.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := DistFiles("1.2.3", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != 9 {
		t.Errorf("snapshot dist files = %v, want 4 archives + 4 SBOMs + checksums", snapshot)
	}
	if err := CheckDist(dir, "1.2.3", false); err == nil {
		t.Error("CheckDist passed an incomplete dist")
	}
	for _, name := range snapshot {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckDist(dir, "1.2.3", false); err != nil {
		t.Errorf("CheckDist snapshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailsuite_1.2.3_linux_amd64.tar.gz"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDist(dir, "1.2.3", false); err == nil {
		t.Error("CheckDist accepted an empty file")
	}
	for _, name := range snapshot {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	signed, err := DistFiles("1.2.3", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range signed {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckDist(dir, "1.2.3", true); err != nil {
		t.Errorf("CheckDist signed: %v", err)
	}
	names, err := ReleaseAssets(dir, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 39 {
		t.Errorf("a release has %d files, and docs/architecture.md says 39", len(names))
	}
	if !slices.Equal(names, signed) {
		t.Errorf("ReleaseAssets = %v, want %v", names, signed)
	}
	for _, want := range []string{
		"checksums.txt.sigstore.json",
		"checksums.txt.slsaprovenance1.sigstore.json",
		"tailsuite_1.2.3_linux_amd64.tar.gz.slsaprovenance1.sigstore.json",
		"tailsuite_1.2.3_linux_amd64.tar.gz.cyclonedx.sigstore.json",
		"tailsuite_1.2.3_linux_amd64.tar.gz.sbom.json.sigstore.json",
		"install.sh", "tailsuite-pr.yml", "tailsuite-pr.yml.sigstore.json", "provenance.json", "digests.txt", "image.sbom.json", "image.provenance.json",
	} {
		if !slices.Contains(names, want) {
			t.Errorf("release assets missing %s", want)
		}
	}
	if _, err := ReleaseAssets(dir, "1.2.3"); err == nil {
		t.Error("ReleaseAssets accepted a tag without v")
	}
}

func TestCheckFormula(t *testing.T) {
	tag := "v1.2.3"
	sums := testChecksums(t, tag)
	formula, err := RenderFormula(tag, sums)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckFormula(tag, sums, formula); err != nil {
		t.Errorf("CheckFormula: %v", err)
	}
	if err := CheckFormula(tag, sums, append(formula, []byte("\n# edited\n")...)); err == nil {
		t.Error("CheckFormula accepted an edited formula")
	}
	if err := CheckFormula(tag, sums, []byte("class Tailsuite < Formula\nend\n")); err == nil {
		t.Error("CheckFormula accepted a wrong formula")
	}
}
