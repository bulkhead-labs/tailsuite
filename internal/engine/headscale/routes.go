package headscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Subnet routes, and the LANs behind them (0066, 0068, 0069).

// withLANs notes the plan's routes and LANs. nodes has the LANs' machines, which
// are running.
func (l *Lab) withLANs(plan engine.LabPlan, lans []engine.LAN, nodes []sandbox.Node) error {
	machines, err := engine.LANNodes(lans, nodes)
	if err != nil {
		return err
	}
	l.lans, l.machines, l.served = lans, machines, plan.Served(machines)
	for _, d := range plan.Devices {
		if len(engine.IPv4Routes(d.Routes.Advertised)) > 0 {
			l.routes = append(l.routes, d)
		}
	}
	return nil
}

// Machines are the machines behind the lab's subnet routers.
func (l *Lab) Machines() []engine.LANNode { return slices.Clone(l.machines) }

// Serves says whether f, the filter of m's router, holds m's own marker from the
// last Apply. headscale gives a router a rule only for what its routes that are on
// overlap, and the marker's rule is for m's address alone.
func (l *Lab) Serves(f engine.Filter, m engine.LANNode) bool {
	l.mu.Lock()
	port := l.machine
	l.mu.Unlock()
	return port != 0 && f.HasMachineMarker(port, m.IPv4)
}

// Forwards asks the kernel of m's router whether its guard is whole, and whether
// it passes traffic from the tailnet on to its LANs.
func (l *Lab) Forwards(ctx context.Context, m engine.LANNode) error {
	for _, n := range l.nodes {
		if n.Name == m.Router {
			return engine.CheckGuard(ctx, l.sb, n.Sandbox, l.lans)
		}
	}
	return fmt.Errorf("the lab has no node %s", m.Router)
}

// checkGuards asks each device's kernel whether the guard around the LANs is
// whole, all at once. A lab without LANs has none.
func (l *Lab) checkGuards(ctx context.Context) error {
	errs := make([]error, len(l.nodes))
	var wg sync.WaitGroup
	for i, n := range l.nodes {
		wg.Go(func() { errs[i] = engine.CheckGuard(ctx, l.sb, n.Sandbox, l.lans) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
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
// advertises, and turns off the rest. headscale knows a route only once its router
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
		want := engine.IPv4Routes(d.Routes.On())
		if sameRoutes(now.Approved, want) {
			continue
		}
		if _, err := l.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", now.ID.String(), "--routes", joinRoutes(want), "-o", "json"); err != nil {
			return fmt.Errorf("headscale: turning on the routes of %s: %w", d.Name, err)
		}
		if now, err = l.routesOf(ctx, d.Name); err != nil {
			return err
		}
		if !sameRoutes(now.Approved, want) {
			return fmt.Errorf("headscale: %s was to have the routes %q on, and headscale has %q", d.Name, joinRoutes(want), joinRoutes(now.Approved))
		}
	}
	return nil
}

// waitAdvertised waits until headscale knows every route that a device
// advertises, and returns what it has for the device.
func (l *Lab) waitAdvertised(ctx context.Context, d engine.PlanDevice) (routed, error) {
	want := engine.IPv4Routes(d.Routes.Advertised)
	for {
		now, err := l.routesOf(ctx, d.Name)
		if err != nil && ctx.Err() == nil {
			return routed{}, err
		}
		if err == nil && !slices.ContainsFunc(want, func(p netip.Prefix) bool { return !slices.Contains(now.Available, p) }) {
			return now, nil
		}
		select {
		case <-ctx.Done():
			return routed{}, &engine.NotReadyError{Node: d.Name, Reason: fmt.Sprintf("headscale doesn't know yet that it advertises %s (waited %s)", joinRoutes(want), l.wait.Bound)}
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

func joinRoutes(routes []netip.Prefix) string {
	var out []string
	for _, r := range routes {
		out = append(out, r.String())
	}
	return strings.Join(out, ",")
}
