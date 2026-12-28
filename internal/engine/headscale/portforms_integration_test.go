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
	// lowered is headscale's copy: the policy goes through Lower, as a run's
	// does.
	lowered := func(src []byte) ([]byte, error) {
		low, err := Lower(tailnet(t, string(src)))
		return low.Policy, errors.Join(err, low.Err())
	}
	check := func(ctx context.Context, src []byte) error {
		_, err := l.headscale(ctx, src, "policy", "check", "-f", "/dev/stdin")
		return err
	}
	portforms.Check(t.Context(), t, portforms.Lab{
		Sandbox: l.sb,
		Nodes:   nodes,
		Valid: func(ctx context.Context, src []byte) error {
			pol, err := lowered(src)
			if err != nil {
				return err
			}
			return check(ctx, pol)
		},
		Apply: func(ctx context.Context, src []byte) error {
			pol, err := lowered(src)
			if err != nil {
				return err
			}
			_, err = l.Apply(ctx, pol)
			return err
		},
		Filter: func(ctx context.Context, name string) (engine.Filter, error) {
			return l.CompiledFilter(ctx, l.nodes[name])
		},
	}, portforms.Cases())

	portforms.LogBadRules(t, func(src []byte) string {
		var ee *execError
		switch err := check(t.Context(), src); {
		case err == nil:
			return "taken"
		case errors.As(err, &ee):
			return "rejected: " + ee.stderr
		default:
			return "no answer: " + err.Error()
		}
	})
}
