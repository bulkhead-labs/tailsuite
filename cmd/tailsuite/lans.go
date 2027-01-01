package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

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
	return slices.Concat(p.Warnings, runner.LANWarnings(p.Lab, e.Capabilities()), runner.ExitNodeWarnings(p, e.Capabilities()))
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
// LANs of a lab, or of either of diff's two (0068), or has no block left for its
// stand-in for the internet (0071). Without either it asks nothing.
func checkRanges(ctx context.Context, plans ...engine.LabPlan) error {
	for _, plan := range plans {
		if _, err := freeBlock(ctx, plan); err != nil {
			return err
		}
	}
	return nil
}

// freeBlock is checkRanges for one plan, with its stand-in moved to a block that no
// network of Docker's has.
func freeBlock(ctx context.Context, plan engine.LabPlan) (engine.LabPlan, error) {
	if !buildsLANs(plan) {
		return plan, nil
	}
	cli, err := docker.Connect(ctx)
	if err != nil {
		return plan, err
	}
	defer func() { _ = cli.Close() }()
	lans := slices.Clone(plan.LANs)
	if plan.Internet != nil {
		taken, err := docker.Ranges(ctx, cli)
		if err != nil {
			return plan, err
		}
		in, err := engine.PlanStandIn(plan.Internet.Router, plan, taken)
		if err != nil {
			return plan, err
		}
		plan.Internet = &in
		lans = append(lans, model.LAN{Range: in.Range}) // with no name: it's no LAN of lab.yaml's
	}
	return plan, docker.CheckRanges(ctx, cli, lans)
}

// buildsLANs says whether a lab has a LAN, or the network of a stand-in for the
// internet, which is made like one. An IPv6 LAN isn't built.
func buildsLANs(plan engine.LabPlan) bool {
	return plan.Internet != nil || slices.ContainsFunc(plan.LANs, func(l model.LAN) bool { return l.Range.Addr().Is4() })
}

// labInternet is a lab's stand-in for the internet, in its state: which device is
// the exit node, and the block that was free when the lab started.
type labInternet struct {
	ExitNode string       `json:"exit_node"`
	Range    netip.Prefix `json:"range"`
}

func internetOf(plan engine.LabPlan) *labInternet {
	if plan.Internet == nil {
		return nil
	}
	return &labInternet{ExitNode: plan.Internet.Router, Range: plan.Internet.Range}
}

// onItsBlock is the plan of p with the stand-in where the lab that's up has it. A lab
// whose stand-in is behind another exit node than the plan's is an error, and so is
// one where only the lab or only the plan has a stand-in, or a block that no stand-in
// may have. The words are about the stand-in: a lab without one may be of a project
// with no exit node, or with two that were on.
func onItsBlock(plan engine.LabPlan, p *project.Project, up *labInternet) (engine.LabPlan, error) {
	now := internetOf(plan)
	switch {
	case up == nil && now == nil:
		return plan, nil
	case up == nil:
		return plan, fmt.Errorf("has no stand-in for the internet, and the project needs one behind %s now", now.ExitNode)
	case now == nil:
		why := "the project needs none now"
		if exit, on := suite.ExitNode(p.Tailnet); exit == "" {
			why = "the project has no exit node now"
		} else if len(on) > 1 {
			why += fmt.Sprintf(": %s are each on as an exit node, and nothing says which one a device uses", strings.Join(on, " and "))
		}
		return plan, fmt.Errorf("has its stand-in for the internet behind %s, and %s", up.ExitNode, why)
	case up.ExitNode != now.ExitNode:
		return plan, fmt.Errorf("has its stand-in for the internet behind %s, and the project needs it behind %s now", up.ExitNode, now.ExitNode)
	}
	in, err := engine.StandInAt(up.ExitNode, up.Range)
	if err != nil {
		return plan, fmt.Errorf("has a state that can't be right: %w", err)
	}
	plan.Internet = &in
	return plan, nil
}

// behind are up's lines for what's behind a device of the lab: its LANs' machines
// and, for the exit node, the stand-in for the internet.
func behind(lab engine.Lab, plan engine.LabPlan, device string) string {
	var b strings.Builder
	for _, m := range lab.Machines() {
		if m.Router == device {
			fmt.Fprintf(&b, "    %-14s %s, on the LAN %s behind it\n", m.Name, m.IPv4, m.LAN)
		}
	}
	l, ok := lab.(engine.InternetLab)
	if !ok {
		return b.String()
	}
	if in, ok := l.Internet(); ok && in.Router == device {
		fmt.Fprintf(&b, "    %-14s %s, the lab's stand-in for the internet\n", in.Name, in.IPv4)
		if !plan.ExitNodeOn() {
			fmt.Fprintf(&b, "    %-14s Nobody reaches it: tofu/ doesn't turn on %s for %s\n", "", model.ExitRoute, device)
		}
	}
	return b.String()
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
