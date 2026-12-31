package main

import (
	"context"
	"fmt"
	"io"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// readProject loads a project, and adds to its warnings what the policy's own
// reader finds in it.
func readProject(dir string) (*project.Project, error) {
	p, err := project.Load(dir)
	if err != nil {
		return nil, err
	}
	p.Warnings = append(p.Warnings, suite.NewResolver(p.Tailnet).ApproverWarnings()...)
	return p, nil
}

// projectWarnings are what's right in each of a project's files and doesn't fit
// together, and what a run on this engine leaves out for its LANs (0066) and its
// exit nodes (0071).
func projectWarnings(p *project.Project, e engine.Engine) []string {
	return slices.Concat(p.Warnings, runner.LANWarnings(p.Lab, e.Capabilities()), runner.ExitNodeWarnings(p.Lab, e.Capabilities()))
}

// withoutRoutes takes the routes and the LANs out of a plan, for an engine that
// refuses them: every path to a machine behind a router is REFUSED there, so its
// lab is the same as if there were none.
func withoutRoutes(plan engine.LabPlan) engine.LabPlan {
	plan.LANs = nil
	for i := range plan.Devices {
		plan.Devices[i].Routes = model.Routes{}
	}
	return plan
}

// checkRanges stops before anything is created when this computer can't hold the
// LANs of a lab, or of either of diff's two (0068). Without LANs it asks nothing.
func checkRanges(ctx context.Context, plans ...engine.LabPlan) error {
	for _, plan := range plans {
		if !buildsLANs(plan) {
			continue
		}
		cli, err := docker.Connect(ctx)
		if err != nil {
			return err
		}
		err = docker.CheckRanges(ctx, cli, plan.LANs)
		_ = cli.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// buildsLANs says whether a lab has a LAN. An IPv6 one isn't built.
func buildsLANs(plan engine.LabPlan) bool {
	return slices.ContainsFunc(plan.LANs, func(l model.LAN) bool { return l.Range.Addr().Is4() })
}

// gatewayWarning is the sandbox's warning that the computer is on the lab's
// internal networks (0042), or "" for a lab with a LAN: it isn't on those (0068).
func gatewayWarning(sb interface{ HostGatewayWarning() string }, plan engine.LabPlan) string {
	if buildsLANs(plan) {
		return ""
	}
	return sb.HostGatewayWarning()
}

// sameLANs says whether two plans have the same LANs, wherever lab.yaml has them.
func sameLANs(a, b []model.LAN) bool {
	return slices.EqualFunc(a, b, func(x, y model.LAN) bool {
		return x.Name == y.Name && x.Range == y.Range && x.Router == y.Router && slices.Equal(x.Machines, y.Machines)
	})
}

func sayWarnings(stderr io.Writer, warnings []string) {
	for _, w := range warnings {
		_, _ = fmt.Fprintf(stderr, "tailsuite: warning: %s\n", runner.OneLine(w))
	}
}
