package runner

import (
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// What a run and a diff say of machines behind subnet routers (decision 0066).
// The matrix, the headline, the baseline pack and a diff are about devices
// alone (#173), and no sentence of theirs may read as covering a LAN.

// lansNotCompared warns of a diff in which a version has a LAN.
const lansNotCompared = "Paths to machines behind routers aren't compared yet (#173), so a change that opens or closes one isn't seen here."

// LANWarnings are what a run of a project with a LAN leaves out, on an engine
// with these capabilities.
func LANWarnings(lab project.Lab, caps engine.Capabilities) []string {
	switch {
	case len(lab.LANs) == 0:
		return nil
	case caps.Support(engine.SubnetRoutes) == engine.Refused:
		return []string{"Machines behind routers aren't in the matrix or the baseline yet (#173), and a test of one is REFUSED until this engine can build a LAN (#234)."}
	}
	return []string{"Machines behind routers aren't in the matrix or the baseline yet (#173). Only your tests check the paths to them."}
}

// between goes after "path" in a count of the paths between devices, for a
// project where those aren't all the paths it declares.
func between(lans bool) string {
	if lans {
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
