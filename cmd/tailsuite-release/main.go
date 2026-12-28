// Command tailsuite-release renders the release files GoReleaser does not:
// install.sh, Formula/tailsuite.rb, provenance.json and digests.txt, and
// checks a release's dist directory and formula (decision 0045).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/bulkhead-labs/tailsuite/internal/release"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "install-script":
		err = cmdInstallScript(args[1:], stdout, stderr)
	case "user-workflow":
		err = cmdUserWorkflow(args[1:], stdout, stderr)
	case "formula":
		err = cmdFormula(args[1:], stdout, stderr)
	case "provenance":
		err = cmdProvenance(args[1:], stdout, stderr)
	case "digests":
		err = cmdDigests(args[1:], stdout, stderr)
	case "check-dist":
		err = cmdCheckDist(args[1:], stdout, stderr)
	case "release-assets":
		err = cmdReleaseAssets(args[1:], stdout, stderr)
	case "asset-names":
		err = cmdAssetNames(args[1:], stdout, stderr)
	case "check-formula":
		err = cmdCheckFormula(args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		printUsage(stdout)
		return 0
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite-release: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `tailsuite-release renders and checks release files (decision 0045).

Usage:
  tailsuite-release install-script --version vX.Y.Z --template PATH --out PATH
  tailsuite-release user-workflow --version vX.Y.Z --commit SHA --template PATH --out PATH
  tailsuite-release formula --version vX.Y.Z --checksums PATH --out PATH
  tailsuite-release provenance --version vX.Y.Z --commit SHA --run-id ID \
      (--checksums PATH | --blob PATH | --image-digest sha256:...) --out PATH
  tailsuite-release digests --version vX.Y.Z --digest sha256:... --out PATH
  tailsuite-release check-dist --version VERSION --dist DIR [--signed]
  tailsuite-release release-assets --version vX.Y.Z --dist DIR
  tailsuite-release asset-names --version vX.Y.Z
  tailsuite-release check-formula --version vX.Y.Z --checksums PATH --formula PATH
`)
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("tailsuite-release "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func read(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a path the release job passes
	return b, err
}

func write(path string, data []byte, mode os.FileMode) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: release output directory
			return err
		}
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return nil
}

func parse(fs *flag.FlagSet, args []string) (bool, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, nil
		}
		return false, err
	}
	if fs.NArg() != 0 {
		return false, fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	return true, nil
}

func cmdInstallScript(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flags("install-script", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	template := fs.String("template", "", "install.sh.in template")
	out := fs.String("out", "", "output file")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *template == "" || *out == "" {
		return errors.New("install-script needs --version, --template and --out")
	}
	tmpl, err := read(*template)
	if err != nil {
		return err
	}
	script, err := release.RenderInstallScript(tmpl, *version)
	if err != nil {
		return err
	}
	return write(*out, script, 0o755)
}

func cmdUserWorkflow(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flags("user-workflow", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	commit := fs.String("commit", "", "the commit the tag points to")
	template := fs.String("template", "", "tailsuite-pr.yml.in template")
	out := fs.String("out", "", "output file")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *commit == "" || *template == "" || *out == "" {
		return errors.New("user-workflow needs --version, --commit, --template and --out")
	}
	tmpl, err := read(*template)
	if err != nil {
		return err
	}
	workflow, err := release.RenderUserWorkflow(tmpl, *version, *commit)
	if err != nil {
		return err
	}
	return write(*out, workflow, 0o644)
}

func cmdFormula(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flags("formula", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	checksums := fs.String("checksums", "", "checksums.txt")
	out := fs.String("out", "", "output formula path")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *checksums == "" || *out == "" {
		return errors.New("formula needs --version, --checksums and --out")
	}
	sums, err := read(*checksums)
	if err != nil {
		return err
	}
	formula, err := release.RenderFormula(*version, sums)
	if err != nil {
		return err
	}
	return write(*out, formula, 0o644)
}

func cmdProvenance(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flags("provenance", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	commit := fs.String("commit", "", "40-character commit SHA")
	runID := fs.String("run-id", "", "GitHub Actions run ID")
	checksums := fs.String("checksums", "", "checksums.txt for release subjects")
	blob := fs.String("blob", "", "one artifact file to hash")
	imageDigest := fs.String("image-digest", "", "container image digest sha256:...")
	out := fs.String("out", "", "output predicate path")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *commit == "" || *runID == "" || *out == "" {
		return errors.New("provenance needs --version, --commit, --run-id and --out")
	}
	modes := 0
	for _, v := range []string{*checksums, *blob, *imageDigest} {
		if v != "" {
			modes++
		}
	}
	if modes != 1 {
		return errors.New("provenance needs exactly one of --checksums, --blob or --image-digest")
	}
	var subjects []release.Subject
	switch {
	case *checksums != "":
		data, err := read(*checksums)
		if err != nil {
			return err
		}
		subjects, err = release.SubjectsFromChecksums(data)
		if err != nil {
			return err
		}
	case *blob != "":
		s, err := release.SubjectForFile(*blob)
		if err != nil {
			return err
		}
		subjects = []release.Subject{s}
	case *imageDigest != "":
		s, err := release.ImageSubject(*imageDigest)
		if err != nil {
			return err
		}
		subjects = []release.Subject{s}
	}
	pred, err := release.RenderProvenance(release.Provenance{
		Tag:      *version,
		Commit:   *commit,
		RunID:    *runID,
		Subjects: subjects,
	})
	if err != nil {
		return err
	}
	return write(*out, pred, 0o644)
}

func cmdDigests(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flags("digests", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	digest := fs.String("digest", "", "image digest sha256:...")
	out := fs.String("out", "", "output file")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *digest == "" || *out == "" {
		return errors.New("digests needs --version, --digest and --out")
	}
	data, err := release.RenderDigests(*version, *digest)
	if err != nil {
		return err
	}
	return write(*out, data, 0o644)
}

func cmdCheckDist(args []string, stdout io.Writer, stderr io.Writer) error {
	fs := flags("check-dist", stderr)
	version := fs.String("version", "", "archive version (X.Y.Z or snapshot)")
	dist := fs.String("dist", "dist", "dist directory")
	signed := fs.Bool("signed", false, "also require signatures, attestations and generated release files")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" {
		return errors.New("check-dist needs --version")
	}
	if err := release.CheckDist(*dist, *version, *signed); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s has every expected %s artifact\n", *dist, map[bool]string{true: "signed release", false: "snapshot"}[*signed])
	return nil
}

func cmdReleaseAssets(args []string, stdout io.Writer, stderr io.Writer) error {
	fs := flags("release-assets", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	dist := fs.String("dist", "dist", "dist directory")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" {
		return errors.New("release-assets needs --version")
	}
	names, err := release.ReleaseAssets(*dist, *version)
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := fmt.Fprintln(stdout, name); err != nil {
			return err
		}
	}
	return nil
}

func cmdAssetNames(args []string, stdout io.Writer, stderr io.Writer) error {
	fs := flags("asset-names", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" {
		return errors.New("asset-names needs --version")
	}
	names, err := release.AssetNames(*version)
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := fmt.Fprintln(stdout, name); err != nil {
			return err
		}
	}
	return nil
}

func cmdCheckFormula(args []string, stdout io.Writer, stderr io.Writer) error {
	fs := flags("check-formula", stderr)
	version := fs.String("version", "", "release tag vX.Y.Z")
	checksums := fs.String("checksums", "", "checksums.txt")
	formula := fs.String("formula", "", "formula fetched from the tap")
	ok, err := parse(fs, args)
	if err != nil || !ok {
		return err
	}
	if *version == "" || *checksums == "" || *formula == "" {
		return errors.New("check-formula needs --version, --checksums and --formula")
	}
	sums, err := read(*checksums)
	if err != nil {
		return err
	}
	got, err := read(*formula)
	if err != nil {
		return err
	}
	if err := release.CheckFormula(*version, sums, got); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s matches %s's checksums\n", *formula, *version)
	return nil
}
