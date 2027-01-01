package headscale

import (
	"context"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/jointest"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func TestJoinWithASlowSession(t *testing.T) {
	jointest.Slow(t, func(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) error {
		l := &Lab{sb: sb, nodes: []engine.Node{{Name: node.Name, Sandbox: node}}}
		return l.join(ctx, 0, engine.PlanDevice{Name: node.Name, Tags: []string{"tag:db"}}, 0, false, false)
	})
}
