package tofu

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Export writes dest/tofu/tailsuite.tf (this release's shipped module) and
// dest/tofu/tailnet.auto.tfvars (values), both 0644 in a 0755 tofu/
// directory (decision 0044). dest must already be a directory.
//
// It refuses if tofu/ holds anything other than those two files, since
// those could change what production applies, and if either file exists
// without force. With force it replaces only those two files. Both files
// are built and checked with CheckProject in a temporary directory under
// dest first, so a failure never touches tofu/.
func Export(dest string, values []byte, force bool) error {
	fi, err := os.Stat(dest)
	if err != nil {
		return fmt.Errorf("export destination %s: %w", dest, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("export destination %s isn't a directory", dest)
	}
	tofuDir := filepath.Join(dest, "tofu")
	var existing []string
	tofuThere := false
	tfi, err := os.Lstat(tofuDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("%s: %w", tofuDir, err)
	case !tfi.IsDir():
		return fmt.Errorf("%s isn't a directory", tofuDir)
	default:
		tofuThere = true
		entries, err := os.ReadDir(tofuDir)
		if err != nil {
			return fmt.Errorf("%s: %w", tofuDir, err)
		}
		for _, e := range entries {
			existing = append(existing, e.Name())
		}
	}

	var others []string
	for _, n := range existing {
		if n != ModuleFile && n != ValuesFile {
			others = append(others, n)
		}
	}
	if len(others) > 0 {
		slices.Sort(others)
		return fmt.Errorf("%s contains other entries (%s), which export never touches; move them out first", tofuDir, strings.Join(others, ", "))
	}
	var present []string
	for _, n := range existing {
		if slices.Contains([]string{ModuleFile, ValuesFile}, n) {
			present = append(present, n)
		}
	}
	if len(present) > 0 && !force {
		slices.Sort(present)
		names := make([]string, len(present))
		for i, n := range present {
			names[i] = "tofu/" + n
		}
		verb := "already exist"
		if len(present) == 1 {
			verb = "already exists"
		}
		return fmt.Errorf("%s %s in %s; --force replaces only tofu/%s and tofu/%s", strings.Join(names, " and "), verb, dest, ModuleFile, ValuesFile)
	}

	tmp, err := os.MkdirTemp(dest, ".tailsuite-export-")
	if err != nil {
		return err
	}
	moved := false
	defer func() {
		if !moved {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o755); err != nil { //nolint:gosec // G302: a project folder the user commits
		return err
	}
	for name, b := range map[string][]byte{
		ModuleFile: Current().Module,
		ValuesFile: values,
	} {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, b, 0o644); err != nil { //nolint:gosec // G306: a project file the user commits
			return err
		}
		if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: a project file the user commits
			return err
		}
	}
	if problems := CheckProject(tmp); len(problems) > 0 {
		return fmt.Errorf("export would write a tofu/ tailsuite can't stand in for production with: %s", strings.Join(problems, "; "))
	}

	if len(existing) == 0 {
		if err := os.Rename(tmp, tofuDir); err != nil {
			// On platforms where a rename can't replace an existing empty
			// directory, remove that empty directory and retry.
			if !tofuThere || os.Remove(tofuDir) != nil {
				return err
			}
			if err := os.Rename(tmp, tofuDir); err != nil {
				return err
			}
		}
		moved = true
		return nil
	}
	for _, name := range []string{ModuleFile, ValuesFile} {
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(tofuDir, name)); err != nil {
			return err
		}
	}
	return nil
}
