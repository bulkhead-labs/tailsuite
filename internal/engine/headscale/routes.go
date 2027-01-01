package headscale

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Subnet routes, and the LANs behind them (0066, 0068, 0069).

// withLANs notes the plan's routes and LANs, and its exit node. nodes has the LANs'
// machines and the stand-in for the internet, which are running.
func (l *Lab) withLANs(plan engine.LabPlan, lans []engine.LAN, nodes []sandbox.Node) error {
	machines, err := engine.LANNodes(lans, nodes)
	if err != nil {
		return err
	}
	if l.standIn, l.hasStandIn, err = engine.StandInNode(lans, nodes); err != nil {
		return err
	}
	l.lans, l.machines, l.served, l.exitOn = lans, machines, plan.Served(machines), plan.ExitNodeOn()
	if l.exitOn {
		l.served = append(l.served, engine.Served{LANNode: l.standIn, Route: model.ExitRoute})
	}
	for _, d := range plan.Devices {
		r := routing{d.Name, engine.IPv4Routes(d.Routes.Advertised), engine.IPv4Routes(d.Routes.On())}
		if l.isExit(d.Name) {
			r.offers = append(r.offers, exitRoutes...)
			if l.exitOn {
				r.on = append(r.on, exitRoutes...)
			}
		}
		if len(r.offers) > 0 {
			l.routes = append(l.routes, r)
		}
	}
	return nil
}

// routing is a device with the routes it advertises, and those that are to be on.
type routing struct {
	name       string
	offers, on []netip.Prefix
}

// Machines are the machines behind the lab's subnet routers.
func (l *Lab) Machines() []engine.LANNode { return slices.Clone(l.machines) }

// Serves says whether f, the filter of m's router, holds m's own marker from the
// last Apply. headscale gives a router a rule only for what its routes that are on
// overlap, and the marker's rule is for m's address alone. An exit node gets every
// rule while it's on, so there Forwards asks for a second sign.
func (l *Lab) Serves(f engine.Filter, m engine.LANNode) bool {
	l.mu.Lock()
	port := l.machine
	l.mu.Unlock()
	return port != 0 && f.HasMachineMarker(port, m.IPv4)
}

// Forwards asks the kernel of m's router whether its guard is whole, and whether
// it passes traffic from the tailnet on to its LANs. Where that's the exit node, its
// own network map has to list the route to m too.
func (l *Lab) Forwards(ctx context.Context, m engine.LANNode) error {
	n, err := l.node(m.Router)
	if err != nil {
		return err
	}
	if l.isExit(n.Name) {
		k := slices.IndexFunc(l.served, func(s engine.Served) bool { return s.Name == m.Name })
		if k < 0 {
			return fmt.Errorf("the lab has no route to %s through %s", m.Name, m.Router)
		}
		nm, err := l.Netmap(ctx, n)
		if err != nil {
			return err
		}
		if why := l.lacks(nm, l.served[k]); why != "" {
			return fmt.Errorf("node %s: %s", n.Name, why)
		}
	}
	return engine.CheckGuard(ctx, l.sb, n.Sandbox, l.lans)
}

func (l *Lab) node(name string) (engine.Node, error) {
	for _, n := range l.nodes {
		if n.Name == name {
			return n, nil
		}
	}
	return engine.Node{}, fmt.Errorf("the lab has no node %s", name)
}

// checkGuards asks each device's kernel whether the guard is whole. A lab without
// LANs and without an exit node has none.
func (l *Lab) checkGuards(ctx context.Context) error {
	if len(l.lans) == 0 {
		return nil
	}
	if err := engine.CheckGuards(ctx, l.sb, l.nodes, l.lans); err != nil {
		return fmt.Errorf("headscale: %w", err)
	}
	return nil
}

// routed is a node's routes, as headscale has them.
type routed struct {
	ID        json.Number    `json:"id"`
	Name      string         `json:"given_name"`
	Available []netip.Prefix `json:"available_routes"`
	Approved  []netip.Prefix `json:"approved_routes"`
}

// setRoutes turns on exactly the routes that tofu/ lists and each router
// or exit node advertises, and turns off the rest. headscale knows a route only once its router
// has told it, so it waits for that, in the readiness wait's bound.
func (l *Lab) setRoutes(ctx context.Context) error {
	if len(l.routes) == 0 {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, l.wait.Bound)
	defer cancel()
	for _, d := range l.routes {
		now, err := l.waitAdvertised(wait, d)
		switch {
		case err != nil && ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return err
		}
		if sameRoutes(now.Approved, d.on) {
			continue
		}
		if _, err := l.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", now.ID.String(), "--routes", engine.JoinRoutes(d.on), "-o", "json"); err != nil {
			return fmt.Errorf("headscale: turning on the routes of %s: %w", d.name, err)
		}
		if now, err = l.routesOf(ctx, d.name); err != nil {
			return err
		}
		if !sameRoutes(now.Approved, d.on) {
			return fmt.Errorf("headscale: %s was to have the routes %q on, and headscale has %q", d.name, engine.JoinRoutes(d.on), engine.JoinRoutes(now.Approved))
		}
	}
	return nil
}

// waitAdvertised waits until headscale knows every route that a device
// advertises, and returns what it has for the device.
func (l *Lab) waitAdvertised(ctx context.Context, d routing) (routed, error) {
	for {
		now, err := l.routesOf(ctx, d.name)
		if err != nil && ctx.Err() == nil {
			return routed{}, err
		}
		if err == nil && !slices.ContainsFunc(d.offers, func(p netip.Prefix) bool { return !slices.Contains(now.Available, p) }) {
			return now, nil
		}
		select {
		case <-ctx.Done():
			return routed{}, &engine.NotReadyError{Node: d.name, Reason: fmt.Sprintf("headscale doesn't know yet that it advertises %s (waited %s)", engine.JoinRoutes(d.offers), l.wait.Bound)}
		case <-time.After(l.wait.Poll):
		}
	}
}

func (l *Lab) routesOf(ctx context.Context, name string) (routed, error) {
	out, err := l.headscale(ctx, nil, "nodes", "list", "-o", "json")
	var all []routed
	if err == nil {
		err = json.Unmarshal(out, &all)
	}
	if err != nil {
		return routed{}, fmt.Errorf("headscale: reading the routes of %s: %w", name, err)
	}
	i := slices.IndexFunc(all, func(r routed) bool { return r.Name == name })
	if i < 0 {
		return routed{}, fmt.Errorf("headscale: it has no node %s", name)
	}
	return all[i], nil
}

// sameRoutes says whether two lists have the same routes, in any order.
func sameRoutes(a, b []netip.Prefix) bool {
	return slices.Equal(slices.SortedFunc(slices.Values(a), netip.Prefix.Compare), slices.SortedFunc(slices.Values(b), netip.Prefix.Compare))
}
