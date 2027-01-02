package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// refusedTofu is why a project's lab is refused when its tofu/ isn't tailsuite's
// module alone, or its module is missing, edited or too old for it (0014).
func refusedTofu(problems []string) string {
	msg := "a lab can't stand in for production: tofu/ must apply only tailsuite's module (decision 0032), and "
	for i, p := range problems {
		if i > 0 {
			msg += "; "
		}
		msg += p
	}
	return msg
}

// cmdUpgrade is `tailsuite upgrade tofu` (0014, 0032, 0045): it puts this
// release's tailsuite.tf and shipped .terraform.lock.hcl in tofu/, and
// leaves the values alone. A module that this build doesn't know, an
// edited one or a newer release's, is replaced only with --force.
func cmdUpgrade(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "tofu" {
		return fail(stderr, errors.New("upgrade: say what to upgrade: tailsuite upgrade tofu"))
	}
	set := flags("upgrade tofu", stderr)
	dir := set.String("dir", ".", "the project")
	force := set.Bool("force", false, "replace a tailsuite.tf that this tailsuite doesn't know: an edited one, or a newer release's")
	if ok, code := parse(set, args[1:], 0); !ok {
		return code
	}
	// A mistyped --dir would otherwise leave a stray tofu/ behind.
	if _, err := os.Stat(filepath.Join(*dir, project.LabFile)); err != nil {
		return fail(stderr, fmt.Errorf("%s isn't a tailsuite project (no %s): tailsuite init makes one", *dir, project.LabFile))
	}
	path := filepath.Join(*dir, "tofu", tofu.ModuleFile)
	lockPath := filepath.Join(*dir, "tofu", tofu.LockFile)
	cur := tofu.Current()
	old, err := os.ReadFile(path) //nolint:gosec // G304: the user's own project
	needModule := true
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: a project folder the user commits
			return fail(stderr, err)
		}
	case err != nil:
		return fail(stderr, err)
	case bytes.Equal(old, cur.Module):
		needModule = false
	default:
		if r, ok := tofu.Shipped(old); !ok && !*force {
			return fail(stderr, fmt.Errorf("%s isn't one this tailsuite knows. If a newer release wrote it, use that release. If it was edited, --force replaces it and %s with this release's: the edits are lost, and OpenTofu's next apply destroys any resource they added. %s stays%s", path, tofu.LockFile, tofu.ValuesFile, tofu.NextApply(filepath.Dir(path))))
		} else if ok {
			_, _ = fmt.Fprintf(stdout, "Replacing the module from release %s.\n", r.Name)
		}
	}
	oldLock, lockErr := os.ReadFile(lockPath) //nolint:gosec // G304: the user's own project
	needLock := true
	switch {
	case errors.Is(lockErr, fs.ErrNotExist):
	case lockErr != nil:
		return fail(stderr, lockErr)
	case bytes.Equal(oldLock, cur.Lock):
		needLock = false
	}
	if !needModule && !needLock {
		return wrote(fmt.Fprintf(stdout, "%s is already this release's.\n", path))
	}
	if needModule {
		if err := os.WriteFile(path, cur.Module, 0o644); err != nil { //nolint:gosec // G306: a project file the user commits
			return fail(stderr, err)
		}
	}
	if needLock {
		if err := os.WriteFile(lockPath, cur.Lock, 0o644); err != nil { //nolint:gosec // G306: a project file the user commits
			return fail(stderr, err)
		}
	}
	return wrote(fmt.Fprintf(stdout, "Wrote this release's %s and %s (Tailscale provider %s); tailnet.auto.tfvars is unchanged.\n", path, lockPath, tofu.ProviderVersion))
}
