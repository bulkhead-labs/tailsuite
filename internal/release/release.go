// Package release renders the release artifacts GoReleaser does not: the
// version-stamped install script, the workflow file users copy (decision
// 0052), the Homebrew formula, the SLSA provenance
// predicate, digests.txt and the expected release asset list (decision 0045).
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// Repository is the GitHub repository that ships tailsuite.
	Repository = "bulkhead-labs/tailsuite"
	// RepositoryURL is the repository's public URL.
	RepositoryURL = "https://github.com/" + Repository
	// WorkflowFile is the release workflow, relative to the repository root.
	WorkflowFile = ".github/workflows/release.yml"
	// WorkflowName is the release workflow's file name, as Fulcio records it.
	WorkflowName = "release.yml"
	// Issuer is GitHub Actions' OIDC issuer.
	Issuer = "https://token.actions.githubusercontent.com"
	// TapRepository is the Homebrew tap that receives the formula.
	TapRepository = "bulkhead-labs/homebrew-tap-tailsuite"
	// FormulaPath is the formula's path in the tap.
	FormulaPath = "Formula/tailsuite.rb"
	// Image is the container image, without a tag or digest.
	Image = "ghcr.io/bulkhead-labs/tailsuite"
	// InstallScriptVersionMarker is replaced by the release tag in install.sh.
	InstallScriptVersionMarker = "@TAILSUITE_VERSION@"
	// WorkflowCommitMarker is replaced by the tag's commit in the workflow
	// file users copy, which also holds InstallScriptVersionMarker.
	WorkflowCommitMarker = "@TAILSUITE_COMMIT@"
	// License is the SPDX license identifier of tailsuite and its formula.
	License = "Apache-2.0"
	// ChecksumsFile is GoReleaser's checksums file name.
	ChecksumsFile = "checksums.txt"
	// ProvenanceFile is the release-level SLSA provenance predicate's name.
	ProvenanceFile = "provenance.json"
	// InstallScriptFile is the generated install script asset.
	InstallScriptFile = "install.sh"
	// UserWorkflowFile is the workflow file users copy to run the Action
	// (decision 0052).
	UserWorkflowFile = "tailsuite-pr.yml"
	// DigestsFile names the container digest asset.
	DigestsFile = "digests.txt"
	// ImageSBOMPath is the container image's CycloneDX SBOM asset.
	ImageSBOMPath = "image.sbom.json"
	// ImageProvenancePath is the container image's SLSA provenance asset.
	ImageProvenancePath = "image.provenance.json"
)

// Platform is one supported release platform.
type Platform struct {
	OS   string
	Arch string
}

// Platforms are the released platforms, in formula and asset order.
var Platforms = []Platform{
	{OS: "linux", Arch: "amd64"},
	{OS: "linux", Arch: "arm64"},
	{OS: "darwin", Arch: "amd64"},
	{OS: "darwin", Arch: "arm64"},
}

var (
	tagRE     = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	runIDRE   = regexp.MustCompile(`^[0-9]+$`)
	digestRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// ValidateTag checks a release tag is vX.Y.Z.
func ValidateTag(tag string) error {
	if !tagRE.MatchString(tag) {
		return fmt.Errorf("version %q is not a release tag (want vX.Y.Z)", tag)
	}
	return nil
}

// ValidateVersion checks an archive/snapshot version: X.Y.Z or X.Y.Z-...
func ValidateVersion(version string) error {
	if !versionRE.MatchString(version) {
		return fmt.Errorf("version %q is not a release or snapshot version", version)
	}
	return nil
}

// ArchiveVersion is the tag without its leading v, as GoReleaser's .Version
// uses it in archive names.
func ArchiveVersion(tag string) (string, error) {
	if err := ValidateTag(tag); err != nil {
		return "", err
	}
	return strings.TrimPrefix(tag, "v"), nil
}

// WorkflowIdentity is the exact Fulcio certificate identity of the release.
func WorkflowIdentity(tag string) string {
	return "https://github.com/" + Repository + "/" + WorkflowFile + "@refs/tags/" + tag
}

// ArchiveName is the release archive's asset name.
func ArchiveName(version, osName, arch string) (string, error) {
	if err := ValidateVersion(version); err != nil {
		return "", err
	}
	ok := slices.ContainsFunc(Platforms, func(p Platform) bool {
		return p.OS == osName && p.Arch == arch
	})
	if !ok {
		return "", fmt.Errorf("unsupported platform %s/%s", osName, arch)
	}
	return "tailsuite_" + version + "_" + osName + "_" + arch + ".tar.gz", nil
}

// ParseChecksums parses GoReleaser's checksums.txt: one "<sha256>  <name>"
// line per file, with no paths, duplicates or malformed hashes.
func ParseChecksums(data []byte) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("checksums line %d: want \"<sha256>  <name>\"", i+1)
		}
		sum, name := fields[0], fields[1]
		if !sha256RE.MatchString(sum) {
			return nil, fmt.Errorf("checksums line %d: %q is not a lowercase SHA-256", i+1, sum)
		}
		if name != filepath.Base(name) || name == "." || name == ".." || !nameRE.MatchString(name) {
			return nil, fmt.Errorf("checksums line %d: invalid file name %q", i+1, name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("checksums line %d: duplicate entry for %s", i+1, name)
		}
		out[name] = sum
	}
	if len(out) == 0 {
		return nil, errors.New("checksums file is empty")
	}
	return out, nil
}

// RenderInstallScript stamps the release tag into the install script template.
func RenderInstallScript(template []byte, tag string) ([]byte, error) {
	if err := ValidateTag(tag); err != nil {
		return nil, err
	}
	if n := bytes.Count(template, []byte(InstallScriptVersionMarker)); n != 1 {
		return nil, fmt.Errorf("install script template has %d %s markers, want 1", n, InstallScriptVersionMarker)
	}
	out := bytes.Replace(template, []byte(InstallScriptVersionMarker), []byte(tag), 1)
	if bytes.Contains(out, []byte(InstallScriptVersionMarker)) {
		return nil, errors.New("install script still contains its version marker")
	}
	return out, nil
}

// RenderUserWorkflow stamps the release tag, and the commit it points to,
// into the workflow file users copy. What runs is pinned by the commit; the
// tag beside it is for people, and for the bots that update pins.
func RenderUserWorkflow(template []byte, tag, commit string) ([]byte, error) {
	if err := ValidateTag(tag); err != nil {
		return nil, err
	}
	if !commitRE.MatchString(commit) {
		return nil, fmt.Errorf("commit %q is not a full lowercase SHA-1", commit)
	}
	line := []byte("uses: " + Repository + "/action@" + WorkflowCommitMarker + " # " + InstallScriptVersionMarker + "\n")
	if n := bytes.Count(template, line); n != 1 {
		return nil, fmt.Errorf("workflow template has %d lines that use the Action, want 1", n)
	}
	out := bytes.Replace(template, line, []byte("uses: "+Repository+"/action@"+commit+" # "+tag+"\n"), 1)
	if bytes.Contains(out, []byte("@TAILSUITE_")) {
		return nil, errors.New("workflow file still contains a marker")
	}
	return out, nil
}

// RenderFormula renders Formula/tailsuite.rb for one release from
// checksums.txt. The four platform archives must all have checksums.
func RenderFormula(tag string, checksums []byte) ([]byte, error) {
	version, err := ArchiveVersion(tag)
	if err != nil {
		return nil, err
	}
	sums, err := ParseChecksums(checksums)
	if err != nil {
		return nil, err
	}
	type entry struct {
		osName, arch, url, sum string
	}
	get := func(osName, arch string) (entry, error) {
		name, err := ArchiveName(version, osName, arch)
		if err != nil {
			return entry{}, err
		}
		sum, ok := sums[name]
		if !ok {
			return entry{}, fmt.Errorf("checksums has no entry for %s", name)
		}
		return entry{
			osName: osName,
			arch:   arch,
			url:    RepositoryURL + "/releases/download/" + tag + "/" + name,
			sum:    sum,
		}, nil
	}
	var b strings.Builder
	b.WriteString("class Tailsuite < Formula\n")
	b.WriteString("  desc \"Prove what your tailnet allows, with real traffic in a local lab\"\n")
	b.WriteString("  homepage \"" + RepositoryURL + "\"\n")
	b.WriteString("  version \"" + version + "\"\n")
	b.WriteString("  license \"" + License + "\"\n")
	block := func(indent, osName, arch string) error {
		e, err := get(osName, arch)
		if err != nil {
			return err
		}
		keyword := "on_intel"
		if arch == "arm64" {
			keyword = "on_arm"
		}
		fmt.Fprintf(&b, "%s%s do\n", indent, keyword)
		fmt.Fprintf(&b, "%s  url \"%s\"\n", indent, e.url)
		fmt.Fprintf(&b, "%s  sha256 \"%s\"\n", indent, e.sum)
		fmt.Fprintf(&b, "%send\n", indent)
		return nil
	}
	b.WriteString("\n  on_macos do\n")
	if err := block("    ", "darwin", "arm64"); err != nil {
		return nil, err
	}
	if err := block("    ", "darwin", "amd64"); err != nil {
		return nil, err
	}
	b.WriteString("  end\n")
	b.WriteString("\n  on_linux do\n")
	if err := block("    ", "linux", "arm64"); err != nil {
		return nil, err
	}
	if err := block("    ", "linux", "amd64"); err != nil {
		return nil, err
	}
	b.WriteString("  end\n")
	b.WriteString(`
  def install
    bin.install "tailsuite"
  end

  test do
    output = shell_output("#{bin}/tailsuite version")
    assert_match "tailsuite v#{version} ", output
    assert_match "node agent: linux/amd64, linux/arm64", output
  end
end
`)
	return []byte(b.String()), nil
}

// Subject is one artifact described by provenance.
type Subject struct {
	// Name is the asset's file name or image reference.
	Name string
	// URI is where it lives; empty means the release download URL.
	URI string
	// SHA256 is its lowercase hex SHA-256 digest.
	SHA256 string
}

// SubjectsFromChecksums lists checksums.txt's entries in name order.
func SubjectsFromChecksums(checksums []byte) ([]Subject, error) {
	sums, err := ParseChecksums(checksums)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]Subject, 0, len(names))
	for _, name := range names {
		out = append(out, Subject{Name: name, SHA256: sums[name]})
	}
	return out, nil
}

// SubjectForFile hashes one file into a provenance subject.
func SubjectForFile(file string) (Subject, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: a build artifact whose path the release job chose
	if err != nil {
		return Subject{}, err
	}
	sum := sha256.Sum256(b)
	return Subject{Name: filepath.Base(file), SHA256: hex.EncodeToString(sum[:])}, nil
}

// ImageSubject describes the container image by its manifest digest.
func ImageSubject(digest string) (Subject, error) {
	if !digestRE.MatchString(digest) {
		return Subject{}, fmt.Errorf("image digest %q is not sha256:<64 hex>", digest)
	}
	ref := Image + "@" + digest
	return Subject{
		Name:   ref,
		URI:    ref,
		SHA256: strings.TrimPrefix(digest, "sha256:"),
	}, nil
}

// Provenance is the input to RenderProvenance.
type Provenance struct {
	Tag      string
	Commit   string
	RunID    string
	Subjects []Subject
}

type provenancePredicate struct {
	BuildDefinition buildDefinition `json:"buildDefinition"`
	RunDetails      runDetails      `json:"runDetails"`
}

type buildDefinition struct {
	BuildType            string               `json:"buildType"`
	ExternalParameters   map[string]any       `json:"externalParameters"`
	InternalParameters   map[string]any       `json:"internalParameters"`
	ResolvedDependencies []resourceDescriptor `json:"resolvedDependencies"`
}

type resourceDescriptor struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
}

type runDetails struct {
	Builder  builder  `json:"builder"`
	Metadata metadata `json:"metadata"`
}

type builder struct {
	ID string `json:"id"`
}

type metadata struct {
	InvocationID string `json:"invocationId"`
}

// RenderProvenance renders a SLSA v1 provenance predicate naming this release
// workflow, tag, commit, run and every subject's SHA-256.
func RenderProvenance(p Provenance) ([]byte, error) {
	if err := ValidateTag(p.Tag); err != nil {
		return nil, err
	}
	if !commitRE.MatchString(p.Commit) {
		return nil, fmt.Errorf("commit %q is not a full lowercase SHA-1", p.Commit)
	}
	if !runIDRE.MatchString(p.RunID) {
		return nil, fmt.Errorf("run id %q is not numeric", p.RunID)
	}
	if len(p.Subjects) == 0 {
		return nil, errors.New("provenance needs at least one subject")
	}
	seen := map[string]bool{}
	deps := []resourceDescriptor{{
		URI:    "git+" + RepositoryURL + "@refs/tags/" + p.Tag,
		Digest: map[string]string{"gitCommit": p.Commit},
	}}
	for _, s := range p.Subjects {
		if s.URI == "" && !nameRE.MatchString(s.Name) {
			return nil, fmt.Errorf("invalid subject name %q", s.Name)
		}
		if s.URI != "" && (s.Name == "" || strings.ContainsAny(s.Name, " \t\r\n")) {
			return nil, fmt.Errorf("invalid subject name %q", s.Name)
		}
		if !sha256RE.MatchString(s.SHA256) {
			return nil, fmt.Errorf("subject %s: %q is not a lowercase SHA-256", s.Name, s.SHA256)
		}
		if seen[s.Name] {
			return nil, fmt.Errorf("duplicate subject %s", s.Name)
		}
		seen[s.Name] = true
		uri := s.URI
		if uri == "" {
			uri = RepositoryURL + "/releases/download/" + p.Tag + "/" + s.Name
		}
		deps = append(deps, resourceDescriptor{
			URI:    uri,
			Digest: map[string]string{"sha256": s.SHA256},
		})
	}
	ref := "refs/tags/" + p.Tag
	pred := provenancePredicate{
		BuildDefinition: buildDefinition{
			BuildType: RepositoryURL + "/" + WorkflowFile + "@v1",
			ExternalParameters: map[string]any{
				"repository": Repository,
				"workflow":   WorkflowFile,
				"ref":        ref,
				"tag":        p.Tag,
			},
			InternalParameters: map[string]any{
				"github": map[string]any{
					"event_name": "push",
					"repository": Repository,
					"workflow":   WorkflowFile,
					"ref":        ref,
					"sha":        p.Commit,
					"run_id":     p.RunID,
					"tag":        p.Tag,
				},
			},
			ResolvedDependencies: deps,
		},
		RunDetails: runDetails{
			Builder:  builder{ID: WorkflowIdentity(p.Tag)},
			Metadata: metadata{InvocationID: RepositoryURL + "/actions/runs/" + p.RunID},
		},
	}
	b, err := json.MarshalIndent(pred, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// RenderDigests renders digests.txt: one digest-only image reference.
func RenderDigests(tag, digest string) ([]byte, error) {
	if err := ValidateTag(tag); err != nil {
		return nil, err
	}
	if !digestRE.MatchString(digest) {
		return nil, fmt.Errorf("image digest %q is not sha256:<64 hex>", digest)
	}
	return []byte(Image + "@" + digest + "\n"), nil
}

// ParseDigests reads digests.txt and returns the image digest.
func ParseDigests(data []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		return "", errors.New("digests.txt must contain exactly one image reference")
	}
	ref := lines[0]
	prefix := Image + "@"
	if !strings.HasPrefix(ref, prefix) {
		return "", fmt.Errorf("digests.txt entry %q is not %s@sha256:<digest>", ref, Image)
	}
	digest := strings.TrimPrefix(ref, prefix)
	if !digestRE.MatchString(digest) {
		return "", fmt.Errorf("digests.txt digest %q is not sha256:<64 hex>", digest)
	}
	return digest, nil
}

// DistFiles lists the release assets for an archive version. signed adds the
// signature bundles, attestations and the files the release job generates
// after GoReleaser.
func DistFiles(version string, signed bool) ([]string, error) {
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	var out []string
	archives := make([]string, 0, len(Platforms))
	for _, p := range Platforms {
		name, err := ArchiveName(version, p.OS, p.Arch)
		if err != nil {
			return nil, err
		}
		archives = append(archives, name)
		out = append(out, name, name+".sbom.json")
	}
	out = append(out, ChecksumsFile)
	if !signed {
		return out, nil
	}
	for _, name := range archives {
		out = append(out,
			name+".sigstore.json",
			name+".slsaprovenance1.sigstore.json",
			name+".cyclonedx.sigstore.json",
			name+".sbom.json.sigstore.json",
		)
	}
	out = append(out,
		ChecksumsFile+".sigstore.json",
		ChecksumsFile+".slsaprovenance1.sigstore.json",
		ProvenanceFile,
		ProvenanceFile+".sigstore.json",
		InstallScriptFile,
		InstallScriptFile+".sigstore.json",
		UserWorkflowFile,
		UserWorkflowFile+".sigstore.json",
		DigestsFile,
		DigestsFile+".sigstore.json",
		ImageSBOMPath,
		ImageSBOMPath+".sigstore.json",
		ImageProvenancePath,
		ImageProvenancePath+".sigstore.json",
	)
	return out, nil
}

// CheckDist checks a dist directory has every non-empty expected file.
func CheckDist(dir, version string, signed bool) error {
	files, err := DistFiles(version, signed)
	if err != nil {
		return err
	}
	var missing []string
	for _, name := range files {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			missing = append(missing, name+": "+err.Error())
			continue
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			missing = append(missing, name+": not a non-empty regular file")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("dist %s is incomplete:\n  %s", dir, strings.Join(missing, "\n  "))
	}
	return nil
}

// AssetNames lists the signed release asset names for a tag without checking
// a dist directory.
func AssetNames(tag string) ([]string, error) {
	version, err := ArchiveVersion(tag)
	if err != nil {
		return nil, err
	}
	files, err := DistFiles(version, true)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = path.Base(f)
	}
	return out, nil
}

// ReleaseAssets lists the signed release asset names in a dist directory,
// after checking each exists and is non-empty.
func ReleaseAssets(dir, tag string) ([]string, error) {
	version, err := ArchiveVersion(tag)
	if err != nil {
		return nil, err
	}
	if err := CheckDist(dir, version, true); err != nil {
		return nil, err
	}
	files, err := DistFiles(version, true)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = path.Base(f)
	}
	return out, nil
}

// CheckFormula compares a formula fetched from the tap with the one
// RenderFormula produces for this release's checksums.
func CheckFormula(tag string, checksums, formula []byte) error {
	want, err := RenderFormula(tag, checksums)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(formula)) {
		return errors.New("the Homebrew formula does not match this release's checksums")
	}
	return nil
}
