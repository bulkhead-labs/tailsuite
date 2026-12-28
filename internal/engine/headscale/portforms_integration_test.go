//go:build integration

package headscale

import (
	"context"
	"errors"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/portforms"
)

// Every port and protocol form the docs give, with real traffic (0055).
func TestPortForms(t *testing.T) {
	var plan engine.LabPlan
	for _, d := range portforms.Devices() {
		plan.Devices = append(plan.Devices, engine.PlanDevice{Name: d, Tags: []string{portforms.Tag(d)}})
	}
	l := start(t, string(portforms.Policy(nil)), plan)
	nodes := map[string]portforms.Node{}
	for name, n := range l.nodes {
		nodes[name] = portforms.Node{Sandbox: n.Sandbox, IPv4: n.IPv4}
	}
	ask := func(ctx context.Context, src []byte) (string, error) {
		_, err := l.headscale(ctx, src, "policy", "check", "-f", "/dev/stdin")
		var ee *execError
		if errors.As(err, &ee) {
			return ee.stderr, nil
		}
		return "", err
	}
	// First, so that nothing the cases meet can lose the answers.
	portforms.LogBadRules(t.Context(), t, ask)

	portforms.Check(t.Context(), t, portforms.Lab{
		Sandbox: l.sb,
		Nodes:   nodes,
		Marker:  l.port,
		// headscale's copy: the policy goes through Lower, as a run's does.
		Lower: func(src []byte) ([]byte, error) {
			low, err := Lower(tailnet(t, string(src)))
			return low.Policy, errors.Join(err, low.Err())
		},
		Ask: ask,
		Set: l.SetPolicy,
		Netmap: func(ctx context.Context, name string) (engine.Netmap, error) {
			return l.Netmap(ctx, l.nodes[name])
		},
	}, portforms.Cases())
}
