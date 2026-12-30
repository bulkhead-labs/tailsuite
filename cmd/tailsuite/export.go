package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/bulkhead-labs/tailsuite/internal/model"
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
	sayWarnings(stderr, p.Warnings)
	values, devices, tagged, err := project.ExportTFVars(p.Tailnet)
	if err != nil {
		return fail(stderr, err)
	}
	if err := tofu.Export(dest, values, *force); err != nil {
		return fail(stderr, err)
	}
	routed := ""
	if n := withRoutes(p.Tailnet); n > 0 {
		routed = fmt.Sprintf(", %d with routes", n)
	}
	return wrote(fmt.Fprintf(stdout, "Wrote tofu/%s and tofu/%s to %s (%d devices, %d tagged%s).\n", tofu.ModuleFile, tofu.ValuesFile, dest, devices, tagged, routed))
}

// withRoutes counts the devices whose routes tofu/ turns on.
func withRoutes(t model.Tailnet) int {
	n := 0
	for _, d := range t.Devices {
		if len(d.Routes.Enabled) > 0 {
			n++
		}
	}
	return n
}
