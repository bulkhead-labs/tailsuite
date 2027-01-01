//go:build integration

package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// ownRoutes adds to each device's own network map the routes of its that are on, as
// laptop's map has them. Tailscale's captures list them there (0070), and headscale
// doesn't. So nothing on headscale shows that Tailscale does.
type ownRoutes struct {
	sandbox.Sandbox
	laptop sandbox.Node
}

func (s ownRoutes) Exec(ctx context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	if strings.Join(spec.Cmd, " ") != "tailscale debug netmap" || n.Name == "laptop" {
		return s.Sandbox.Exec(ctx, n, spec)
	}
	read := func(of sandbox.Node) (nm map[string]any, err error) {
		var out bytes.Buffer
		if code, err := s.Sandbox.Exec(ctx, of, sandbox.ExecSpec{Cmd: spec.Cmd, Stdout: &out, Stderr: spec.Stderr}); err != nil || code != 0 {
			return nil, errors.Join(err, fmt.Errorf("%s: exit %d", of.Name, code))
		}
		return nm, json.Unmarshal(out.Bytes(), &nm)
	}
	own, err := read(n)
	theirs, err2 := read(s.laptop)
	if err := errors.Join(err, err2); err != nil {
		return -1, err
	}
	self := own["SelfNode"].(map[string]any)
	peers, _ := theirs["Peers"].([]any)
	for _, p := range peers {
		if p := p.(map[string]any); reflect.DeepEqual(p["Addresses"], self["Addresses"]) {
			self["AllowedIPs"] = p["AllowedIPs"]
		}
	}
	return 0, json.NewEncoder(spec.Stdout).Encode(own)
}

// The steps of TestSubnetRoutes, on a headscale lab with this engine's own copy of the
// policy, its tags and its markers. The lab is attached to as one of this engine's, so
// its own waits and checks are the ones that run. It shows nothing of what Tailscale
// does with a route.
func TestTailscaleCopyRoutesOnHeadscale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, 5*time.Minute, 0))
	defer cancel()
	sb := newSandbox(ctx, t)
	p := routesProject(t)
	low, err := Lower(p.Tailnet)
	if err := errors.Join(err, low.Err()); err != nil {
		t.Fatal(err)
	}
	plan := engine.PlanEveryDevice(p.Tailnet)
	tagged := plan
	tagged.Devices = slices.Clone(plan.Devices)
	for i, d := range tagged.Devices {
		tagged.Devices[i].User, tagged.Devices[i].Tags = "", tagsFor(d)
	}
	started, err := headscale.New(headscale.Config{Sandbox: sb, Agent: buildAgent(t)}).
		Start(ctx, tagged, engine.Lowering{Engine: headscale.Name, Policy: low.Policy})
	if err != nil {
		t.Fatal(err)
	}
	hs := started.(*headscale.Lab)
	var nodes []sandbox.Node
	var laptop sandbox.Node
	for _, n := range hs.Nodes() {
		if nodes = append(nodes, n.Sandbox); n.Name == "laptop" {
			laptop = n.Sandbox
		}
	}
	for _, m := range hs.Machines() {
		nodes = append(nodes, m.Sandbox)
	}
	const port, machinePort = 41001, 41002
	l, err := New(Config{Sandbox: ownRoutes{sb, laptop}}).Attach(ctx, nodes, plan, port, machinePort)
	if err != nil {
		t.Fatal(err)
	}
	// From here on the markers are this engine's.
	marked, err := withMarkers(withDepotMarker(t, low.Policy), port, plan.Devices, machinePort, l.served)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(hs.SetPolicy(ctx, marked), l.WaitReady(ctx, port)); err != nil {
		t.Fatal(err)
	}
	(&routeSteps{lab: l, sb: sb, project: p, low: low}).run(ctx, t)
}
