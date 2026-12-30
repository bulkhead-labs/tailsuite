package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWaitReadyDeadlineKeepsLastRealReason(t *testing.T) {
	const port = 41000
	// The first poll sees a's missing marker; the next read fails only
	// because the wait's context expired, as a docker exec does at the bound.
	polls := 0
	read := func(ctx context.Context, _ int) (Netmap, error) {
		polls++
		if polls == 1 {
			return Netmap{SelfHomeDERP: 1}, nil
		}
		<-ctx.Done()
		return Netmap{}, fmt.Errorf("netmap: %w", ctx.Err())
	}
	err := WaitReady(context.Background(), []Node{{Name: "a"}}, read, port, Wait{Bound: 50 * time.Millisecond, Poll: 5 * time.Millisecond})
	var nr *NotReadyError
	if !errors.As(err, &nr) || !errors.Is(err, ErrNotReady) {
		t.Fatalf("WaitReady = %v, want *NotReadyError", err)
	}
	if nr.Node != "a" || !strings.Contains(nr.Reason, fmt.Sprintf("doesn't hold the marker on port %d yet", port)) {
		t.Errorf("reason = %q, want a's missing marker", nr.Reason)
	}
	if strings.Contains(nr.Reason, "deadline exceeded") {
		t.Errorf("reason = %q, the deadline read masked the real reason", nr.Reason)
	}
	if !strings.Contains(nr.Reason, "(waited 50ms)") {
		t.Errorf("reason = %q, want the waited note", nr.Reason)
	}
}

func TestWaitReadyDeadlineWithNoPriorReasonReportsContextError(t *testing.T) {
	read := func(ctx context.Context, _ int) (Netmap, error) {
		<-ctx.Done()
		return Netmap{}, fmt.Errorf("netmap: %w", ctx.Err())
	}
	err := WaitReady(context.Background(), []Node{{Name: "a"}}, read, 41000, Wait{Bound: 20 * time.Millisecond, Poll: 5 * time.Millisecond})
	var nr *NotReadyError
	if !errors.As(err, &nr) || !errors.Is(err, ErrNotReady) {
		t.Fatalf("WaitReady = %v, want *NotReadyError", err)
	}
	if !strings.Contains(nr.Reason, "context deadline exceeded") {
		t.Errorf("reason = %q, want the context error", nr.Reason)
	}
}

func TestWaitReadyPreservesImmediateReadError(t *testing.T) {
	read := func(context.Context, int) (Netmap, error) {
		return Netmap{}, errors.New("docker exec failed")
	}
	err := WaitReady(context.Background(), []Node{{Name: "a"}}, read, 41000, Wait{Bound: 30 * time.Millisecond, Poll: 5 * time.Millisecond})
	var nr *NotReadyError
	if !errors.As(err, &nr) || !errors.Is(err, ErrNotReady) {
		t.Fatalf("WaitReady = %v, want *NotReadyError", err)
	}
	if nr.Node != "a" || !strings.Contains(nr.Reason, "docker exec failed") {
		t.Errorf("error = %v, want the read error preserved", err)
	}
}

func TestWaitReadyCancellationReturnsContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	read := func(context.Context, int) (Netmap, error) {
		calls++
		if calls == 2 {
			cancel()
		}
		return Netmap{SelfHomeDERP: 1}, nil // no marker: not ready
	}
	start := time.Now()
	err := WaitReady(ctx, []Node{{Name: "a"}}, read, 41000, Wait{Bound: 5 * time.Second, Poll: time.Millisecond})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitReady = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrNotReady) {
		t.Errorf("WaitReady = %v, cancellation reported as not ready", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("cancellation took %s, not prompt", time.Since(start))
	}
}

// A rule from the marker's own address would satisfy the wait for the marker,
// however its name is written.
func TestIsMarkerSource(t *testing.T) {
	for _, c := range []struct {
		source string
		hosts  map[string]string
		want   bool
	}{
		{"192.0.2.77", nil, true},
		{"192.0.2.77/32", nil, true},
		{" 192.0.2.77\t", nil, true},
		{"doc", map[string]string{"doc": "192.0.2.77"}, true},
		{"doc", map[string]string{"doc": " 192.0.2.77/32 "}, true},
		{" doc", map[string]string{"doc": "192.0.2.77"}, true},
		{"doc\u00a0", map[string]string{"doc": "192.0.2.77"}, true},
		{"doc", map[string]string{"doc ": "192.0.2.77"}, true},
		{"host:doc", map[string]string{"doc": "192.0.2.77"}, true},
		{"Doc", map[string]string{"doc": "192.0.2.77"}, true},
		{"doc", map[string]string{"doc": "192.0.2.78", " doc": "192.0.2.77"}, true},

		{"192.0.2.0/24", nil, false},
		{"192.0.2.78", nil, false},
		{"*", nil, false},
		{"", nil, false},
		{"doc", nil, false},
		{"doc", map[string]string{"doc": "192.0.2.0/24", "other": "192.0.2.77"}, false},
	} {
		if got := IsMarkerSource(c.source, c.hosts); got != c.want {
			t.Errorf("%q with hosts %q: %v, want %v", c.source, c.hosts, got, c.want)
		}
	}
}
