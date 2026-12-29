// Package control puts node agents in a sandbox's nodes and talks to them,
// over the sandbox's exec channel (decisions 0019 and 0020).
package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// AgentPath is where the agent binary goes in every node.
const AgentPath = "/opt/tailsuite/tailsuite-agent"

// AgentFile is the agent binary as a file for sandbox.NodeSpec.Files.
func AgentFile(binary []byte) sandbox.File {
	return sandbox.File{Path: AgentPath, Mode: 0o755, Content: binary}
}

// Entrypoint is a node's entrypoint with the agent in front: the agent
// serves sessions, and runs command, if any, as the node's own process,
// exiting when it exits.
func Entrypoint(node string, command ...string) []string {
	e := []string{AgentPath, "run", "--node", node}
	if len(command) > 0 {
		e = append(append(e, "--"), command...)
	}
	return e
}

// A session's own limits, for a node that stops answering (0061).
const (
	// helloWait bounds a session's first answer. Inside the node, connect may
	// first wait 10 seconds for the agent to start.
	helloWait = 20 * time.Second
	// endWait bounds how long a session may take to end by itself.
	endWait = 5 * time.Second
)

// ErrCutOff is a session that Close cut off because it didn't end in time,
// when that's all that went wrong: an error the exec itself ended with is
// returned without it.
var ErrCutOff = errors.New("the session was cut off")

// errNoHello is why the wait for the first answer ended, when helloWait did
// it and not the caller.
var errNoHello = errors.New("no answer in time")

// Session is one session with a node's agent.
type Session struct {
	*agent.Client
	Node sandbox.Node

	stderr  *limitedBuffer
	cut     context.CancelFunc // ends the exec, whatever the node does
	exited  chan struct{}
	code    int
	execErr error
}

// Start opens a session with a node's agent and checks that it answers as
// that node, within helloWait. The session lasts until Close, or until ctx is
// cancelled; the agent and its listeners outlive it. When Start fails, nothing
// of the session is left running.
func Start(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) (*Session, error) {
	helloCtx, cancel := context.WithTimeoutCause(ctx, helloWait, errNoHello)
	defer cancel()
	return start(ctx, helloCtx, sb, node)
}

// Check is how a lab's start asks whether a node's agent answers as that node:
// it opens a session and ends it. The answer may take as long as ctx allows,
// and ctx must have a deadline. Once it has come, the node has proven itself,
// so a session that's only slow to end is no error (0061). Any other failure
// to end it is.
func Check(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) error {
	s, err := start(ctx, ctx, sb, node)
	if err != nil {
		return err
	}
	if err := s.Close(); !errors.Is(err, ErrCutOff) {
		return err
	}
	return nil
}

// start opens a session that lasts as long as ctx, and waits for its first
// answer as long as helloCtx.
func start(ctx, helloCtx context.Context, sb sandbox.Sandbox, node sandbox.Node) (*Session, error) {
	toAgent, fromHost := io.Pipe()
	fromAgent, toHost := io.Pipe()
	execCtx, cut := context.WithCancel(ctx)
	s := &Session{
		Client: agent.NewClient(fromAgent, fromHost),
		Node:   node,
		stderr: &limitedBuffer{max: 64 << 10},
		cut:    cut,
		exited: make(chan struct{}),
	}
	// If the client stops reading (a bad line, or one too long), nothing
	// would drain the session's output, and Exec would block writing it.
	// Closing the pipe makes those writes fail, so Exec returns.
	go func() {
		<-s.Done()
		_ = fromAgent.CloseWithError(agent.ErrClosed)
	}()
	go func() {
		defer cut()
		s.code, s.execErr = sb.Exec(execCtx, node, sandbox.ExecSpec{
			Cmd:    []string{AgentPath, "connect"},
			Stdin:  toAgent,
			Stdout: toHost,
			Stderr: s.stderr,
		})
		// Exec may return while its stdin copy is still reading: closing
		// the pipe ends it (sandbox.ExecSpec).
		_ = toAgent.Close()
		_ = toHost.Close()
		close(s.exited)
	}()
	hello, err := s.Hello(helloCtx)
	if err != nil {
		_ = s.Close()
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(helloCtx), errNoHello) {
			return nil, fmt.Errorf("the agent in node %s didn't answer within %s%s", node.Name, helloWait, s.stderrNote())
		}
		return nil, fmt.Errorf("agent in node %s: %w%s", node.Name, err, s.stderrNote())
	}
	if hello.Node != node.Name {
		_ = s.Close()
		return nil, fmt.Errorf("the agent in node %s says it's %q", node.Name, hello.Node)
	}
	return s, nil
}

// Close ends the session and waits for its exec to finish, so nothing of it
// uses the sandbox afterwards. A session that doesn't end by itself within
// endWait is cut off, which is an error: ErrCutOff, unless the exec ended with
// one of its own. The agent and its listeners go on.
func (s *Session) Close() error {
	_ = s.Client.Close()
	timer := time.NewTimer(endWait)
	defer timer.Stop()
	select {
	case <-s.exited:
	case <-timer.C:
		s.cut()
		<-s.exited
		late := fmt.Sprintf("agent session in node %s didn't end within %s, and was cut off", s.Node.Name, endWait)
		// Being cut off is all a cancelled exec says. Anything else is news.
		switch {
		case s.execErr != nil && !errors.Is(s.execErr, context.Canceled):
			return fmt.Errorf("%s: %w", late, s.execErr)
		case s.execErr == nil && s.code != 0: // it ended by itself after all
			return fmt.Errorf("%s: it exited %d%s", late, s.code, s.stderrNote())
		}
		return &cutOffError{late}
	}
	if s.execErr != nil {
		return fmt.Errorf("agent session in node %s: %w", s.Node.Name, s.execErr)
	}
	if s.code != 0 {
		return fmt.Errorf("agent session in node %s exited %d%s", s.Node.Name, s.code, s.stderrNote())
	}
	return nil
}

// cutOffError is ErrCutOff, saying which session.
type cutOffError struct{ msg string }

func (e *cutOffError) Error() string { return e.msg }
func (e *cutOffError) Unwrap() error { return ErrCutOff }

func (s *Session) stderrNote() string {
	if msg := strings.TrimSpace(s.stderr.String()); msg != "" {
		return ": " + msg
	}
	return ""
}

// limitedBuffer keeps the first max bytes written to it.
type limitedBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
