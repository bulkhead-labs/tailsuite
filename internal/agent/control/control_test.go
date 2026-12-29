package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// floodingSandbox's Exec answers hello, sends a line the client can't
// read, then writes output until a write fails, as the sandbox's output
// copy does.
type floodingSandbox struct{}

func (floodingSandbox) RunID() string { return "0a1b2c3d" }
func (floodingSandbox) CreateNetwork(context.Context, sandbox.NetworkSpec) (sandbox.Network, error) {
	return sandbox.Network{}, nil
}
func (floodingSandbox) StartNode(context.Context, sandbox.NodeSpec) (sandbox.Node, error) {
	return sandbox.Node{}, nil
}
func (floodingSandbox) Teardown(context.Context) error { return nil }

func (floodingSandbox) Exec(_ context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	in := bufio.NewScanner(spec.Stdin)
	if !in.Scan() {
		return -1, errors.New("no hello")
	}
	var req agent.Request
	_ = json.Unmarshal(in.Bytes(), &req)
	resp, _ := json.Marshal(agent.Response{ID: req.ID, Hello: &agent.Hello{Version: agent.ProtocolVersion, Node: node.Name}})
	if _, err := spec.Stdout.Write(append(resp, '\n')); err != nil {
		return -1, err
	}
	if _, err := spec.Stdout.Write([]byte("not json\n")); err != nil {
		return -1, err
	}
	chunk := []byte(strings.Repeat("x", 64<<10))
	for {
		if _, err := spec.Stdout.Write(chunk); err != nil {
			return -1, err
		}
	}
}

// When the client stops reading, the session's output is closed, so the
// exec ends instead of blocking on a write nobody reads. Without that,
// Close never returns, even after the context ends.
func TestCloseWhenTheClientStopsReading(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := Start(ctx, floodingSandbox{}, sandbox.Node{Name: "n", ID: "x"})
	if err != nil {
		t.Fatal(err)
	}
	<-s.Done()
	closed := make(chan struct{}, 1)
	go func() { _ = s.Close(); closed <- struct{}{} }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close is stuck: the exec is blocked writing output nobody reads")
	}
}

// stuckSandbox is one whose node answers the first requests, then nothing, and
// whose exec doesn't end with its input: only when its context does, as Exec
// must, or by itself, if fails is set.
type stuckSandbox struct {
	floodingSandbox
	answers int
	stderr  string
	fails   chan error // what the exec ends with by itself
	onCut   error      // what it ends with when cut off; nil for the context's own error
	exits   int        // if set, the exit code it ends with when cut off, and no error
	running atomic.Int32
}

func (s *stuckSandbox) Exec(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	s.running.Add(1)
	defer s.running.Add(-1)
	_, _ = spec.Stderr.Write([]byte(s.stderr))
	go func() {
		in := bufio.NewScanner(spec.Stdin)
		for n := 0; in.Scan(); n++ {
			if n >= s.answers {
				continue
			}
			var req agent.Request
			_ = json.Unmarshal(in.Bytes(), &req)
			resp, _ := json.Marshal(agent.Response{ID: req.ID, Hello: &agent.Hello{Version: agent.ProtocolVersion, Node: node.Name}})
			_, _ = spec.Stdout.Write(append(resp, '\n'))
		}
	}()
	select {
	case err := <-s.fails:
		return -1, err
	case <-ctx.Done():
		switch {
		case s.onCut != nil:
			return -1, s.onCut
		case s.exits != 0:
			return s.exits, nil
		}
		return -1, fmt.Errorf("exec in node %s: %w", node.Name, ctx.Err())
	}
}

// Close never waits for good (0061). It says that it cut the session off, and
// still hides nothing the exec ended with. Whichever way it goes, the exec is
// over when Close returns: the sandbox may be torn down next. Only a session
// with nothing else wrong is ErrCutOff.
func TestCloseNeverWaitsForGood(t *testing.T) {
	const cutOff = "agent session in node db didn't end within 5s, and was cut off"
	lost := errors.New("the container is gone")
	for name, c := range map[string]struct {
		onCut error
		exits int
		fails time.Duration // how long after Close starts the exec fails by itself, with lost
		want  string
		took  time.Duration
	}{
		"it never ends":                {nil, 0, time.Hour, cutOff, 5 * time.Second},
		"it ends badly when cut":       {lost, 0, time.Hour, cutOff + ": the container is gone", 5 * time.Second},
		"it exits badly when cut":      {nil, 3, time.Hour, cutOff + ": it exited 3", 5 * time.Second},
		"its exec failed by itself":    {nil, 0, 0, "agent session in node db: the container is gone", 0},
		"its exec fails as it's ended": {nil, 0, 2 * time.Second, "agent session in node db: the container is gone", 2 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			sb := &stuckSandbox{answers: 1, onCut: c.onCut, exits: c.exits, fails: make(chan error, 1)}
			s, err := Start(t.Context(), sb, sandbox.Node{Name: "db", ID: "x"})
			if err != nil {
				t.Fatal(err)
			}
			if c.fails == 0 {
				sb.fails <- lost
				<-s.Done()
			} else {
				defer time.AfterFunc(c.fails, func() { sb.fails <- lost }).Stop()
			}
			start := time.Now()
			err = s.Close()
			if n := sb.running.Load(); n != 0 {
				t.Errorf("%s: the exec is still running after Close", name)
			}
			if err == nil || err.Error() != c.want {
				t.Errorf("%s: %v, want %s", name, err, c.want)
			}
			if took := time.Since(start); took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
			if errors.Is(err, ErrCutOff) != (c.want == cutOff) {
				t.Errorf("%s: whether %v is only a cut is wrong", name, err)
			}
			if strings.Contains(c.want, lost.Error()) && !errors.Is(err, lost) {
				t.Errorf("%s: the exec's own error is lost in %v", name, err)
			}
		})
	}
}

// A node that never says hello is an error that names it and the limit, with
// what connect said, and leaves no exec behind. When the caller's own time ends
// first, that's what the error says.
func TestStartWithAnAgentThatNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sb := &stuckSandbox{stderr: "still waiting\n"}
		start := time.Now()
		_, err := Start(t.Context(), sb, sandbox.Node{Name: "db", ID: "x"})
		if err == nil || err.Error() != "the agent in node db didn't answer within 20s: still waiting" {
			t.Errorf("%v", err)
		}
		if took := time.Since(start); took != helloWait+endWait || sb.running.Load() != 0 {
			t.Errorf("took %s, with %d execs left running", took, sb.running.Load())
		}

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start = time.Now()
		_, err = Start(ctx, sb, sandbox.Node{Name: "db", ID: "x"})
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "didn't answer") {
			t.Errorf("the caller's own time: %v", err)
		}
		if took := time.Since(start); took != time.Second || sb.running.Load() != 0 {
			t.Errorf("the caller's own time: took %s, with %d execs left running", took, sb.running.Load())
		}
	})
}

// Checking an agent has no limit of its own on the answer: the caller's is the
// one that applies, and nothing is left running when it ends.
func TestCheckWaitsAsLongAsItsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit = time.Minute // more than a session's own
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		sb := &stuckSandbox{}
		start := time.Now()
		err := Check(ctx, sb, sandbox.Node{Name: "db", ID: "x"})
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "agent in node db") {
			t.Errorf("%v", err)
		}
		if took := time.Since(start); took != limit || sb.running.Load() != 0 {
			t.Errorf("took %s, with %d execs left running", took, sb.running.Load())
		}
	})
}
