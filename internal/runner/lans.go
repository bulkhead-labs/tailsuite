package runner

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// What a run and a diff say of machines behind subnet routers (decision 0066), and
// of the internet behind an exit node (0071). The matrix, the headline, the
// baseline pack and a diff are about devices alone (#173), and no sentence of
// theirs may read as covering a LAN or the internet.

// lansNotCompared warns of a diff in which a version has a LAN.
const lansNotCompared = "Paths to machines behind routers aren't compared yet (#173), so a change that opens or closes one isn't seen here."

// exitsNotCompared warns of a diff in which a version has an exit node.
const exitsNotCompared = "Paths to the internet, behind an exit node, aren't compared yet (#173), so a change that opens or closes one isn't seen here."

// beyond says whether either version of a diff has paths that it leaves out: see
// between.
func (d *Diff) beyond() bool {
	return slices.Contains(d.Warnings, lansNotCompared) || slices.Contains(d.Warnings, exitsNotCompared)
}

// ExitNodeWarnings are what a run of a project with an exit node leaves out, on an
// engine with these capabilities. Until the engine builds one, the lab has that
// device without what makes it an exit node, and nothing else says so. Where it does,
// a run proves a path to the internet only with one exit node that's on.
func ExitNodeWarnings(p *project.Project, caps engine.Capabilities) []string {
	const left = "The internet, behind an exit node, isn't in the matrix or the baseline yet (#173)"
	exits := p.Lab.ExitNodes()
	exit, on := suite.ExitNode(p.Tailnet)
	builds := caps.Support(engine.ExitNodes) != engine.Refused
	switch {
	case len(exits) == 0:
		return nil
	case builds && len(on) > 1:
		return []string{left + ".", fmt.Sprintf("%s are each on as an exit node, and nothing says which one a device uses. So the lab has them as ordinary devices, and every path to the internet is REFUSED.", strings.Join(on, " and "))}
	case builds && len(on) == 0:
		return []string{fmt.Sprintf("%s. Your tests can't prove a path to it either: tofu/ doesn't turn on %s for %s.", left, model.ExitRoute, exit)}
	case builds:
		return []string{left + ". Only your tests check the paths to it."}
	}
	issue := ""
	if i := slices.IndexFunc(caps, func(e engine.Entry) bool { return e.Capability == engine.ExitNodes }); i >= 0 {
		if n, _, _ := strings.Cut(caps[i].Note, ","); strings.HasPrefix(n, "#") {
			issue = " (" + n + ")"
		}
	}
	has := exits[0] + " as an ordinary device, and not as an exit node"
	if len(exits) > 1 {
		has = strings.Join(exits[:len(exits)-1], ", ") + " and " + exits[len(exits)-1] + " as ordinary devices, and not as exit nodes"
	}
	return []string{fmt.Sprintf("This engine's lab has %s. Every path to the internet is REFUSED, since the engine can't build one yet%s. %s.", has, issue, left)}
}

// LANWarnings are what a run of a project with a LAN leaves out, on an engine
// with these capabilities.
func LANWarnings(lab project.Lab, caps engine.Capabilities) []string {
	switch {
	case len(lab.LANs) == 0:
		return nil
	case caps.Support(engine.SubnetRoutes) == engine.Refused:
		return []string{"Machines behind routers aren't in the matrix or the baseline yet (#173), and a test of one is REFUSED, since this engine doesn't build a LAN."}
	}
	return []string{"Machines behind routers aren't in the matrix or the baseline yet (#173). Only your tests check the paths to them."}
}

// between goes after "path" in a count of the paths between devices, for a
// project where those aren't all the paths it declares.
func between(beyond bool) string {
	if beyond {
		return " between devices"
	}
	return ""
}

// name is a pair as a result names it: laptop → printer (behind office-router).
func (p PairResult) name() string { return pairName(p.From, p.To, p.Through) }

func pairName(from, to string, through *suite.Through) string {
	name := from + " → " + to
	if through != nil {
		name += " (behind " + through.Router + ")"
	}
	return name
}

// by is Through for comparing: the zero value when To is a device.
func (p PairResult) by() suite.Through {
	if p.Through == nil {
		return suite.Through{}
	}
	return *p.Through
}
