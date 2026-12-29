package runner

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The limits on one question to a node (0061). They're far above what a
// healthy node takes, so an overloaded machine doesn't make one look silent.
const (
	// answerWait bounds one answer from a node's agent, beyond what the
	// question itself takes there, such as a probe's own timeout.
	answerWait = 10 * time.Second
	// filterWait bounds one read of a node's filter. When its tailscaled is
	// stuck, the node's own command gives up after 5 seconds.
	filterWait = 10 * time.Second
	// filterTries is how many failed reads of a node's filter it takes for the
	// run to stop trying. The second is for a fault that passes.
	filterTries = 2
)

// silentError is a question nobody answered within its limit.
type silentError struct {
	who   string
	limit time.Duration
}

func (e *silentError) Error() string {
	return fmt.Sprintf("%s stopped answering (nothing came back within %s)", e.who, e.limit)
}

// agentOf and tailscaledOf name who a question is for.
func agentOf(node string) string      { return node + "'s agent" }
func tailscaledOf(node string) string { return node + "'s tailscaled" }

// ask puts one question to a node, and gives up on it after limit. Whoever
// missed a limit isn't asked again in this run: every later question fails at
// once, with the same *silentError, so one silent node costs its limit once
// and not once per path.
//
// Only the question's own limit counts against a node. When ctx ends first,
// as when the matrix's time or the whole run is over, nobody is blamed, and
// the error is ctx's.
func (r *runner) ask(ctx context.Context, who string, limit time.Duration, question func(context.Context) error) error {
	r.mu.Lock()
	missed := r.missed[who]
	r.mu.Unlock()
	if missed != nil {
		return missed
	}
	late := &silentError{who, limit}
	own, cancel := context.WithTimeoutCause(ctx, limit, late)
	defer cancel()
	err := question(own)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(context.Cause(own), late) {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.missed[who] == nil {
		r.missed[who] = late
	}
	return r.missed[who]
}
