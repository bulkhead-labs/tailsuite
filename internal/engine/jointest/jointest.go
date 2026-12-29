// Package jointest checks how an engine's join takes a node whose session is
// slow (decision 0061), once for both engines. The node is scripted, in fake
// time: this is about limits, and never evidence of what a lab does.
package jointest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Key is the auth key a scripted control plane gives out.
const Key = "synthetic-key"

// Slow runs join on a node that's healthy but slow, and on one whose session
// really fails. join joins node in a lab on sb.
func Slow(t *testing.T, join func(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) error) {
	t.Helper()
	lost := errors.New("the container is gone")
	for name, c := range map[string]struct {
		node node
		want error // what join's error wraps
		says string
		took time.Duration
	}{
		"its session ends at once":        {node{}, nil, "", 0},
		"its session takes 6 s to end":    {node{ends: 6 * time.Second}, nil, "", 5 * time.Second},
		"its first answer takes 25 s":     {node{answers: 25 * time.Second}, nil, "", 25 * time.Second},
		"its exec fails":                  {node{ends: 2 * time.Second, err: lost}, lost, "", 2 * time.Second},
		"its exec fails as it's cut off":  {node{ends: time.Hour, err: lost}, lost, "", 5 * time.Second},
		"its session exits with an error": {node{ends: 2 * time.Second, code: 3}, nil, "exited 3", 2 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			err := join(t.Context(), &c.node, sandbox.Node{Name: "db", ID: "x"})
			switch {
			case c.want == nil && c.says == "" && err != nil:
				t.Errorf("%s: join failed: %v", name, err)
			case c.want != nil && !errors.Is(err, c.want), c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)):
				t.Errorf("%s: %v, want %v%s", name, err, c.want, c.says)
			}
			if took := time.Since(start); took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
		})
	}
}

// node is a sandbox with one scripted node in it, and its control plane.
type node struct {
	answers time.Duration // how long its agent takes to answer
	ends    time.Duration // how long its session takes to end, once its input has
	err     error         // what the session's exec ends with, also when it's cut off
	code    int
}

func (*node) RunID() string { return "0a1b2c3d" }
func (*node) CreateNetwork(context.Context, sandbox.NetworkSpec) (sandbox.Network, error) {
	return sandbox.Network{}, nil
}
func (*node) StartNode(context.Context, sandbox.NodeSpec) (sandbox.Node, error) {
	return sandbox.Node{}, nil
}
func (*node) Teardown(context.Context) error { return nil }

func (n *node) Exec(ctx context.Context, in sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	switch cmd := strings.Join(spec.Cmd, " "); {
	case spec.Cmd[0] == control.AgentPath:
		return n.session(ctx, in, spec)
	case strings.Contains(cmd, "preauthkeys"):
		_, _ = fmt.Fprintf(spec.Stdout, `{"key": %q}`, Key)
	case strings.Contains(cmd, "netmap"):
		_, _ = fmt.Fprint(spec.Stdout, `{"SelfNode": {"Addresses": ["100.64.0.1/32"], "HomeDERP": 1}}`)
	}
	return 0, nil
}

func (n *node) session(ctx context.Context, in sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	for lines := bufio.NewScanner(spec.Stdin); lines.Scan(); {
		var req agent.Request
		if err := json.Unmarshal(lines.Bytes(), &req); err != nil {
			return -1, err
		}
		time.Sleep(n.answers)
		resp, err := json.Marshal(agent.Response{ID: req.ID, Hello: &agent.Hello{Version: agent.ProtocolVersion, Node: in.Name}})
		if err != nil {
			return -1, err
		}
		if _, err := spec.Stdout.Write(append(resp, '\n')); err != nil {
			return -1, err
		}
	}
	select {
	case <-time.After(n.ends):
	case <-ctx.Done():
		if n.err == nil {
			return -1, fmt.Errorf("exec in node %s: %w", in.Name, ctx.Err())
		}
	}
	if n.err != nil {
		return -1, n.err
	}
	return n.code, nil
}
