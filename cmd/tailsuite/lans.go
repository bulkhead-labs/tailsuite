package main

import (
	"fmt"
	"io"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
)

// projectWarnings are what's right in each of a project's files and doesn't fit
// together, and what a run leaves out for its LANs (0066).
func projectWarnings(p *project.Project) []string {
	return slices.Concat(p.Warnings, runner.LANWarnings(p.Lab))
}

func sayWarnings(stderr io.Writer, warnings []string) {
	for _, w := range warnings {
		_, _ = fmt.Fprintf(stderr, "tailsuite: warning: %s\n", runner.OneLine(w))
	}
}
