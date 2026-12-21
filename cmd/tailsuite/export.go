package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// cmdExport is `tailsuite export tofu` (decision 0044): it writes
// <dest>/tofu/tailsuite.tf and tailnet.auto.tfvars from the source
// project's declared model. <dest> defaults to the source project and must
// already exist; it needn't be a complete project, so import (M5) can use
// the same writer.
func cmdExport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "tofu" {
		return fail(stderr, errors.New("export: say what to export: tailsuite export tofu"))
	}
	set := flags("export tofu", stderr)
	dir := set.String("dir", ".", "the project to export from")
	force := set.Bool("force", false, "replace tofu/tailsuite.tf and tofu/tailnet.auto.tfvars if they exist")
	if ok, code := parse(set, args[1:], 1); !ok {
		return code
	}
	dest := *dir
	if set.NArg() == 1 {
		dest = set.Arg(0)
	}
	if err := projectProblem(*dir); err != nil {
		return fail(stderr, err)
	}
	p, err := project.Load(*dir)
	if err != nil {
		return fail(stderr, err)
	}
	values, devices, tagged, err := project.ExportTFVars(p.Tailnet)
	if err != nil {
		return fail(stderr, err)
	}
	if err := tofu.Export(dest, values, *force); err != nil {
		return fail(stderr, err)
	}
	return wrote(fmt.Fprintf(stdout, "Wrote tofu/%s and tofu/%s to %s (%d devices, %d tagged).\n", tofu.ModuleFile, tofu.ValuesFile, dest, devices, tagged))
}
