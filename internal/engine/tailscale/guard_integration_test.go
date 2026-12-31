//go:build integration

package tailscale

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

func newSandbox(ctx context.Context, t *testing.T) *docker.Sandbox {
	t.Helper()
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
	return sb
}

// idleDevices starts a lab's devices as the engine does, but with the agent alone and
// a made-up tunnel, so that none of them asks for anything. The lab's name server is
// also on a network of its own with a node called beside, so it can answer for that
// name without asking anyone.
type idleDevices struct {
	sandbox.Sandbox
	beside sandbox.Network
	agent  []byte
}

func (s *idleDevices) CreateNetwork(ctx context.Context, spec sandbox.NetworkSpec) (n sandbox.Network, err error) {
	if n, err = s.Sandbox.CreateNetwork(ctx, spec); err != nil || spec.Name != labNetwork {
		return n, err
	}
	if s.beside, err = s.Sandbox.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "beside"}); err != nil {
		return n, err
	}
	_, err = s.Sandbox.StartNode(ctx, sandbox.NodeSpec{Name: "beside", Role: sandbox.RoleService, Image: TailscaleImage, Networks: []sandbox.Network{s.beside},
		Entrypoint: control.Entrypoint("beside"), Files: []sandbox.File{control.AgentFile(s.agent)}})
	return n, err
}

func (s *idleDevices) StartNode(ctx context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	if spec.Role == sandbox.RoleService {
		spec.Networks = append(slices.Clone(spec.Networks), s.beside)
	} else if spec.Role != sandbox.RoleMachine {
		// Tailscale's own rules, and a peer's routes that have every private address in them.
		const tunnel = `ip link add tailscale0 type dummy && ip link set tailscale0 up &&
			ip rule add pref 5210 fwmark 0x80000/0xff0000 lookup main && ip rule add pref 5230 fwmark 0x80000/0xff0000 lookup default &&
			ip rule add pref 5250 fwmark 0x80000/0xff0000 unreachable && ip rule add pref 5270 lookup 52 && ip route add 100.64.0.0/10 dev tailscale0 table 52 &&
			ip route add 172.16.0.0/12 dev tailscale0 table 52 && ip route add 192.168.0.0/16 dev tailscale0 table 52 && ip route add 10.0.0.0/8 dev tailscale0 table 52 && exec "$@"`
		spec.Entrypoint = append([]string{"sh", "-c", tunnel, "sh"}, control.Entrypoint(spec.Name)...)
	}
	return s.Sandbox.StartNode(ctx, spec)
}

// The guard as this engine sets it, on the network that its devices have: a bridge
// with a way out. Nothing is sent there.
func TestTheGuardOnARealKernel(t *testing.T) {
	ctx := t.Context()
	sb := newSandbox(ctx, t)
	agentBinary := buildAgent(t)
	p := routesProject(t)
	plan := engine.PlanEveryDevice(p.Tailnet)
	lans, err := engine.PlanLANs(plan.LANs)
	if err != nil {
		t.Fatal(err)
	}
	l := &Lab{sb: &idleDevices{Sandbox: sb, agent: agentBinary}, lans: lans}
	if err := l.startNodes(ctx, plan, agentBinary); err != nil {
		t.Fatal(err)
	}
	if err := engine.CheckGuards(ctx, sb, l.nodes, lans); err != nil {
		t.Fatal(err)
	}
	var all sync.WaitGroup
	for _, n := range l.nodes {
		all.Go(func() {
			run := func(script string) (string, error) {
				out, err := l.run(ctx, n.Sandbox, nil, "sh", "-c", script)
				return strings.TrimSpace(string(out)), err
			}
			lookup := func() error { // with a dot, so that no search domain is added
				_, err := run("timeout 5 nslookup -type=a beside.")
				return err
			}
			if out, err := run("ip route get 203.0.113.9"); err != nil || !strings.Contains(out, " via ") {
				t.Errorf("%s has no way out, so this shows nothing: %q, %v", n.Name, out, err)
			}
			if err := lookup(); err != nil {
				t.Errorf("%s doesn't find a name through the lab's name server: %v", n.Name, err)
			}
			rules, err := run("ip -4 rule show | sed -n 's/^\\(10[0-2]\\):\tfrom all/rule del pref \\1/p' | sed 's/ \\[detached\\]//'; ip -4 route show table all | grep -E '^(throw|unreachable) | table 171 ' | sed 's/^/route del /'")
			if err != nil {
				t.Error(err)
				return
			}
			// Two rules, the table's last line, a throw for each LAN and the tailnet, and
			// a router's rule and route for its own LAN.
			want := 3 + len(lans) + 1
			for _, lan := range lans {
				if lan.Router == n.Name {
					want += 2
				}
			}
			if got := len(strings.Split(rules, "\n")); got != want {
				t.Errorf("%s has %d lines of the guard, want %d:\n%s", n.Name, got, want, rules)
			}
			for rule := range strings.Lines(rules) {
				rule = strings.TrimSpace(rule)
				if _, err := run("ip " + rule); err != nil {
					t.Error(err)
					return
				}
				// It names the device and the line, which a rule's has "from all" in.
				line := strings.TrimPrefix(rule, "route del ")
				if pref, rest, ok := strings.Cut(strings.TrimPrefix(rule, "rule del pref "), " "); ok && line == rule {
					line = pref + ": from all " + rest
				}
				missing := "node " + n.Name + ": the guard around the lab isn't whole: its kernel doesn't have " + strconv.Quote(line)
				if err := engine.CheckGuard(ctx, sb, n.Sandbox, lans); err == nil || !strings.Contains(err.Error(), missing) {
					t.Errorf("%s: after %q, CheckGuard says %v", n.Name, rule, err)
				}
				// The peer's route has the lab's own network in it too.
				if err := lookup(); (err != nil) != strings.Contains(rule, "pref 102 ") {
					t.Errorf("%s: after %q, looking up a name: %v", n.Name, rule, err)
				}
				if _, err := run("ip " + strings.Replace(rule, " del ", " add ", 1)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	all.Wait()
	if err := engine.CheckGuards(ctx, sb, l.nodes, lans); err != nil {
		t.Errorf("with the guard whole again: %v", err)
	}
}
