package headscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
)

// The lab's exit node, and the devices that use it (0071).

// exitRoutes are what an exit node advertises. headscale turns both on for either.
var exitRoutes = []netip.Prefix{model.ExitRoute, netip.MustParsePrefix("::/0")}

// isExit says whether a device is the lab's exit node, on or off.
func (l *Lab) isExit(name string) bool { return l.hasStandIn && l.standIn.Router == name }

// Internet is the lab's stand-in for the internet.
func (l *Lab) Internet() (engine.LANNode, bool) { return l.standIn, l.hasStandIn }

// lacks says what a router's network map doesn't show yet of a machine that it
// serves, or nothing. An exit node's filter has every rule while it's on, so the
// machine's marker says which policy it has, and not that the route is on. Its own
// network map says that: of 0.0.0.0/0 by itself, and of a LAN's route by the reversed
// marker.
func (l *Lab) lacks(router engine.Netmap, s engine.Served) string {
	switch {
	case !l.Serves(router.Filter, s.LANNode):
		return fmt.Sprintf("its filter doesn't show that it serves %s (%s)", s.Name, s.IPv4)
	case l.isExit(s.Router) && !slices.Contains(router.Routes, s.Route):
		return fmt.Sprintf("its own network map doesn't list the route %s, to %s", s.Route, s.Name)
	}
	return ""
}

// withReversedMarkers adds the sign that each LAN's route on the exit node is on.
func (l *Lab) withReversedMarkers(pol []byte, port uint16) ([]byte, []engine.PatchOp, error) {
	if !l.hasStandIn {
		return pol, nil, nil
	}
	exit, err := l.node(l.standIn.Router)
	if err != nil {
		return nil, nil, err
	}
	behind := slices.DeleteFunc(slices.Clone(l.served), func(s engine.Served) bool { return s.Router != exit.Name || s.Route == model.ExitRoute })
	return engine.WithReversedMarkers(pol, port, behind, exit.IPv4)
}

// ExitRouteOn asks the exit node whether its own network map has 0.0.0.0/0.
func (l *Lab) ExitRouteOn(ctx context.Context) error {
	if !l.hasStandIn {
		return errors.New("the lab has no exit node")
	}
	exit, err := l.node(l.standIn.Router)
	if err != nil {
		return err
	}
	nm, err := l.Netmap(ctx, exit)
	if err != nil {
		return err
	}
	if !slices.Contains(nm.Routes, model.ExitRoute) {
		return fmt.Errorf("node %s: its own network map doesn't list %s", exit.Name, model.ExitRoute)
	}
	return nil
}

// UsesExit asks a device whether it's told to use the exit node that the last Apply
// chose.
func (l *Lab) UsesExit(ctx context.Context, n engine.Node) error {
	l.mu.Lock()
	want := l.exitID
	l.mu.Unlock()
	got, err := l.exitOf(ctx, n)
	switch {
	case err != nil:
		return err
	case want == "":
		return errors.New("the lab's exit node isn't on")
	case got != want:
		return fmt.Errorf("node %s is told to use the exit node %q, and the lab's is %q", n.Name, got, want)
	}
	return nil
}

// exitOf is the ID of the exit node that a device is told to use, or "".
func (l *Lab) exitOf(ctx context.Context, n engine.Node) (string, error) {
	out, err := l.run(ctx, n.Sandbox, nil, "tailscale", "debug", "prefs")
	if err != nil {
		return "", fmt.Errorf("headscale: node %s's preferences: %w", n.Name, err)
	}
	var prefs struct{ ExitNodeID *string }
	if err := json.Unmarshal(out, &prefs); err != nil {
		return "", fmt.Errorf("headscale: reading node %s's preferences: %w", n.Name, err)
	}
	if prefs.ExitNodeID == nil {
		return "", fmt.Errorf("headscale: node %s's preferences don't say which exit node it uses", n.Name)
	}
	return *prefs.ExitNodeID, nil
}

// chooseExit tells every device but the exit node to use it, if it's on. It asks for
// the exit node's guard first, so no device ever sends it anything that could go past
// the stand-in. And it waits until the exit node and whoever it lets in know each other:
// a device's own software may send at once, such as to a cloud's metadata address, and
// a tunnel that the exit node doesn't know the other end of yet is tried again after 5 s.
func (l *Lab) chooseExit(ctx context.Context, port uint16) error {
	if !l.exitOn {
		return nil
	}
	if err := l.waitReady(ctx, port, false); err != nil {
		return err
	}
	exit, err := l.node(l.standIn.Router)
	if err != nil {
		return err
	}
	nm, err := l.Netmap(ctx, exit)
	if err != nil {
		return err
	}
	if nm.StableID == "" {
		return fmt.Errorf("headscale: node %s's network map doesn't have its ID, so no device can be told to use it", exit.Name)
	}
	if err := engine.CheckGuard(ctx, l.sb, exit.Sandbox, l.lans); err != nil {
		return fmt.Errorf("headscale: %w", err)
	}
	return l.tellExit(ctx, nm.StableID)
}

// tellExit tells every device but the exit node which one to use, or none for "".
//
// By its ID, since a policy may hide the exit node from a device: `tailscale set
// --exit-node` fails then, and a choice by address isn't looked up again once a later
// policy lets the device in.
func (l *Lab) tellExit(ctx context.Context, id string) error {
	if !l.hasStandIn {
		return nil
	}
	errs := make([]error, len(l.nodes))
	var wg sync.WaitGroup
	for i, n := range l.nodes {
		if !l.isExit(n.Name) {
			wg.Go(func() { errs[i] = l.useExit(ctx, n, id) })
		}
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	l.mu.Lock()
	l.exitID = id
	l.mu.Unlock()
	return nil
}

// useExit tells one device which exit node to use, and reads it back: the command is
// one for debugging, so its word isn't taken for it.
func (l *Lab) useExit(ctx context.Context, n engine.Node, id string) error {
	if got, err := l.exitOf(ctx, n); err != nil || got == id {
		return err
	}
	prefs, err := json.Marshal(map[string]any{"ExitNodeIDSet": true, "ExitNodeID": id})
	if err != nil {
		return err
	}
	if _, err := l.run(ctx, n.Sandbox, nil, "tailscale", "debug", "localapi", "PATCH", "/localapi/v0/prefs", string(prefs)); err != nil {
		return fmt.Errorf("headscale: telling node %s which exit node to use: %w", n.Name, err)
	}
	switch got, err := l.exitOf(ctx, n); {
	case err != nil:
		return err
	case got != id:
		return fmt.Errorf("headscale: node %s was told to use the exit node %q, and says %q", n.Name, id, got)
	}
	return nil
}
