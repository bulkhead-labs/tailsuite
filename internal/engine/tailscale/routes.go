package tailscale

import (
	"context"
	"fmt"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Subnet routes and the LANs behind them (0066, 0068, 0069), and what shows that a
// route is on (0070).

// withLANs notes the plan's LANs. nodes has their machines, which are running.
func (l *Lab) withLANs(plan engine.LabPlan, lans []engine.LAN, nodes []sandbox.Node) error {
	machines, err := engine.LANNodes(lans, nodes)
	if err != nil {
		return err
	}
	l.lans, l.machines, l.served = lans, machines, plan.Served(machines)
	return nil
}

// Machines are the machines behind the lab's subnet routers.
func (l *Lab) Machines() []engine.LANNode { return slices.Clone(l.machines) }

// Serves says whether f, the filter of m's router, holds m's own marker. That's
// the first sign that its route is on. Forwards asks for the second.
func (l *Lab) Serves(f engine.Filter, m engine.LANNode) bool {
	return l.machineMarker != 0 && f.HasMachineMarker(l.machineMarker, m.IPv4)
}

// lacks says what a router's network map doesn't show yet of a machine that it
// serves, or nothing. Tailscale lists a device's routes that are on in the
// device's own network map. A marker without that isn't enough here: nobody has
// seen when Tailscale delivers one (0070).
func (l *Lab) lacks(router engine.Netmap, s engine.Served) string {
	switch {
	case !l.Serves(router.Filter, s.LANNode):
		return fmt.Sprintf("its filter doesn't show that it serves %s (%s)", s.Name, s.IPv4)
	case !slices.Contains(router.Routes, s.Route):
		return fmt.Sprintf("its own network map doesn't list the route %s, to %s", s.Route, s.Name)
	}
	return ""
}

// Forwards asks m's router for its own network map, which has to list the route to
// m, and its kernel whether the guard is whole and passes traffic from the tailnet
// on to its LANs.
func (l *Lab) Forwards(ctx context.Context, m engine.LANNode) error {
	i := slices.IndexFunc(l.nodes, func(n engine.Node) bool { return n.Name == m.Router })
	k := slices.IndexFunc(l.served, func(s engine.Served) bool { return s.Name == m.Name })
	if i < 0 || k < 0 {
		return fmt.Errorf("the lab has no route to %s through %s", m.Name, m.Router)
	}
	nm, err := l.Netmap(ctx, l.nodes[i])
	if err != nil {
		return err
	}
	if why := l.lacks(nm, l.served[k]); why != "" {
		return fmt.Errorf("node %s: %s", m.Router, why)
	}
	return engine.CheckGuard(ctx, l.sb, l.nodes[i].Sandbox, l.lans)
}
