//go:build integration

package tailscale

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// headscaleLab is a headscale lab under a policy that isn't headscale's own copy.
type headscaleLab struct {
	*headscale.Lab
	port uint16 // the last policy's markers
}

func (l *headscaleLab) set(ctx context.Context, marked []byte, port uint16) error {
	l.port = port
	return l.SetPolicy(ctx, marked)
}

func (l *headscaleLab) SSHServer(ctx context.Context, n engine.Node) (engine.SSHServer, error) {
	s, err := l.Lab.SSHServer(ctx, n)
	s.Current = s.Policy.HasMarker(l.port)
	return s, err
}

func (l *headscaleLab) StillHolds(ctx context.Context) error {
	for _, n := range l.Nodes() {
		nm, err := l.Netmap(ctx, n)
		if err != nil {
			return err
		}
		if lacks := nm.Lacks(n, l.port); lacks != "" {
			return fmt.Errorf("node %s: %s", n.Name, lacks)
		}
	}
	return nil
}

// The Tailscale engine's copy means what the policy says once users are tags: with
// its own markers, on a headscale lab whose devices have those tags, the logins end as
// they do under the policy itself. It shows nothing of how Tailscale reads the copy.
func TestTailscaleCopyOnHeadscale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, 8*time.Minute, 0))
	defer cancel()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := sb.Teardown(ctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
		_ = sb.Close()
	})
	low, err := sshCopy(sshlogins.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var plan engine.LabPlan
	for _, d := range sshlogins.Plan().Devices {
		plan.Devices = append(plan.Devices, engine.PlanDevice{Name: d.Name, Tags: tagsFor(d), SSH: d.SSH})
	}
	started, err := headscale.New(headscale.Config{Sandbox: sb, Agent: buildAgent(t)}).
		Start(ctx, plan, engine.Lowering{Engine: headscale.Name, Policy: low.Policy})
	if err != nil {
		t.Fatal(err)
	}
	s := &sshSteps{lab: &headscaleLab{Lab: started.(*headscale.Lab)}, sb: sb}
	// Start added headscale's markers. From here on they're this engine's.
	if err := s.apply(ctx, sshlogins.Policy); err != nil {
		t.Fatal(err)
	}
	s.run(ctx, t)
}
