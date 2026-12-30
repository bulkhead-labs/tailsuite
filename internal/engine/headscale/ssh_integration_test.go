//go:build integration

package headscale

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
)

// Tailscale's own SSH server, on a lab that its steps share. They run in order:
// each later one leaves another policy behind.
func TestSSH(t *testing.T) {
	l := start(t, sshlogins.Policy, sshlogins.Plan())
	c := sshlogins.New(t.Context(), t, l.sb, l.Lab)

	// Who gets in, and which half of the policy turns the others away.
	t.Run("TestSSHLogins", func(t *testing.T) {
		c.Servers(t.Context(), t)
		c.Rows(t.Context(), t, sshlogins.Rows())
	})

	// Apply returns once every server has the new SSH policy, so no login is
	// answered by the old one.
	t.Run("TestNoLoginBeforeTheSSHPolicy", func(t *testing.T) {
		c.Changes(t.Context(), t, func(ctx context.Context, policy string) error {
			low, err := Lower(tailnet(t, policy))
			if err := errors.Join(err, low.Err()); err != nil {
				return err
			}
			_, err = l.Apply(ctx, low.Policy)
			return err
		})
		c.Servers(t.Context(), t)
	})

	// The filter's marker alone doesn't make a server ready, whatever rules its SSH
	// policy has.
	t.Run("TestNoSSHMarkerIsNeverReady", func(t *testing.T) {
		const port = 40999 // below any that Apply picks
		marked, _, err := engine.WithMarker([]byte(sshlogins.Policy), port)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.SetPolicy(t.Context(), marked); err != nil {
			t.Fatal(err)
		}
		for name := range l.nodes {
			l.waitFilter(name, func(f engine.Filter) bool { return f.HasMarker(port) })
		}
		was := l.wait
		defer func() { l.wait = was }()
		l.wait = engine.Wait{Bound: 2 * time.Second, Poll: 250 * time.Millisecond}
		err = l.WaitReady(t.Context(), port)
		if !errors.Is(err, engine.ErrNotReady) || !strings.Contains(err.Error(), "its SSH policy doesn't hold the marker yet (waited 2s)") {
			t.Errorf("ready with no SSH marker: %v", err)
		}
	})
}
