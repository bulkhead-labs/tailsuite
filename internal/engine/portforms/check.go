package portforms

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Lab is a lab of either engine, with Devices in it, each tagged with Tag.
type Lab struct {
	Sandbox sandbox.Sandbox
	Nodes   map[string]Node
	// Valid asks the engine's control plane whether it takes a policy, and
	// changes nothing. The error is what it answered.
	Valid func(ctx context.Context, policy []byte) error
	// Apply sets a policy, through the engine's own Lower, and returns once
	// every node's compiled filter is that policy's.
	Apply func(ctx context.Context, policy []byte) error
	// Filter reads a node's compiled filter.
	Filter func(ctx context.Context, name string) (engine.Filter, error)
}

// Node is one of the lab's devices.
type Node struct {
	Sandbox sandbox.Node
	IPv4    netip.Addr
}

const (
	probeTimeout = 3 * time.Second
	// A tunnel's first packets can wait for a WireGuard handshake, and its
	// peer for the network map.
	tunnelBound = 45 * time.Second
)

type checker struct {
	Lab
	sessions map[string]*control.Session
}

// Check proves every case on a lab: what the target's compiled filter holds
// for it, and what TCP, UDP and a ping do. A deny counts only with two
// positive controls, over the same protocol and port: control gets through,
// and the target answers itself.
func Check(ctx context.Context, t *testing.T, lab Lab, cases []Case) {
	t.Helper()
	c := &checker{Lab: lab, sessions: map[string]*control.Session{}}
	for name, n := range lab.Nodes {
		s, err := control.Start(ctx, lab.Sandbox, n.Sandbox)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		c.sessions[name] = s
	}
	var listen []agent.Listener
	for _, p := range Ports {
		listen = append(listen, agent.Listener{Proto: "tcp", Port: int(p)}, agent.Listener{Proto: "udp", Port: int(p)})
	}
	if _, _, err := c.sessions[Target].SetListeners(ctx, listen); err != nil {
		t.Fatal(err)
	}
	for i, round := range Rounds(c.taken(ctx, t, cases)) {
		if !c.round(ctx, t, round) {
			t.Fatalf("round %d stopped, so the cases after it weren't checked", i+1)
		}
	}
}

// taken is the cases the control plane takes. One it doesn't is an error,
// and is left out, so that it doesn't stop the others from being checked.
func (c *checker) taken(ctx context.Context, t *testing.T, cases []Case) []Case {
	t.Helper()
	var out []Case
	for _, round := range Rounds(cases) {
		if c.Valid(ctx, Policy(round)) == nil {
			out = append(out, round...)
			continue
		}
		for _, one := range round {
			if err := c.Valid(ctx, Policy([]Case{one})); err != nil {
				t.Errorf("%s: the control plane doesn't take it: %v", one.Name(), err)
				continue
			}
			out = append(out, one)
		}
	}
	return out
}

// probe is one probe, and what it did.
type probe struct {
	from, to, proto string
	port            uint16
	agent.ProbeResult
}

func (c *checker) send(ctx context.Context, p *probe, timeout time.Duration) {
	r, err := c.sessions[p.from].Probe(ctx, agent.ProbeSpec{
		Proto: p.proto, Host: c.Nodes[p.to].IPv4.String(), Port: int(p.port), Via: engine.TailnetInterface, Timeout: agent.Duration(timeout),
	})
	if err != nil {
		r = agent.ProbeResult{Outcome: agent.Error, Detail: err.Error()}
	}
	p.ProbeResult = r
}

// answered says whether the target got the probe and answered it. A ping's
// answer names no one.
func (p *probe) answered() bool {
	return p.Outcome == agent.Success && (p.proto == "icmp" || p.Peer == p.to)
}

// dropped says whether a probe that went out got no answer at all.
func (p *probe) dropped() bool {
	return p.Outcome == agent.Timeout && !p.Connected && (p.proto == "tcp" || p.Sent == 3)
}

func (p *probe) String() string {
	return fmt.Sprintf("%s → %s:%d/%s: %+v", p.from, p.to, p.port, p.proto, p.ProbeResult)
}

// round checks one case for each source, all at once. It's false when the
// lab, and not a case, is what failed.
func (c *checker) round(ctx context.Context, t *testing.T, round []Case) bool {
	t.Helper()
	if err := c.Apply(ctx, Policy(round)); err != nil {
		t.Errorf("applying the round's policy: %v", err)
		return false
	}
	target, err := c.Filter(ctx, Target)
	if err != nil {
		t.Error(err)
		return false
	}
	// Each tunnel is brought up from one end only: when both ends of one
	// that's down send at once, neither gets through for 5 s (#155). Every
	// case with a rule on the network lets a ping through, so this says no
	// more than the filter already does.
	up := []*probe{{from: Control, to: Target, proto: "icmp"}}
	for i, cs := range round {
		up = append(up, &probe{from: Control, to: Sources[i], proto: "icmp"})
		if !cs.App {
			up = append(up, &probe{from: Sources[i], to: Target, proto: "icmp"})
		}
	}
	each(up, func(p *probe) {
		for deadline := time.Now().Add(tunnelBound); ; {
			if c.send(ctx, p, probeTimeout); p.answered() || time.Now().After(deadline) || ctx.Err() != nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
	for _, p := range up {
		if !p.answered() {
			t.Errorf("no tunnel within %s: %s", tunnelBound, p)
			return false
		}
	}

	// Every probe of the round, and the controls of each, together.
	var all []*probe
	add := func(from, to, proto string, port uint16) *probe {
		p := &probe{from: from, to: to, proto: proto, port: port}
		all = append(all, p)
		return p
	}
	ask := func(from string) []*probe {
		out := []*probe{add(from, Target, "icmp", 0)}
		for _, port := range Ports {
			out = append(out, add(from, Target, "tcp", port), add(from, Target, "udp", port))
		}
		return out
	}
	controls := [][]*probe{ask(Control), ask(Target)}
	asked := make([][]*probe, len(round))
	back := make([][3]*probe, len(round))
	for i, cs := range round {
		if cs.App {
			continue
		}
		s := Sources[i]
		asked[i] = ask(s)
		// No rule goes back, so the target can't ping the source, which
		// answers control and itself.
		back[i] = [3]*probe{add(Target, s, "icmp", 0), add(Control, s, "icmp", 0), add(s, s, "icmp", 0)}
	}
	each(all, func(p *probe) { c.send(ctx, p, probeTimeout) })

	for i, cs := range round {
		t.Run(cs.Name(), func(t *testing.T) {
			from, to := c.Nodes[Sources[i]].IPv4, c.Nodes[Target].IPv4
			if got := Compiled(target, from, to); !got.Equal(cs.Opens) {
				t.Errorf("the target's filter opens %v, want %v: %+v", got, cs.Opens, target.Rules)
			}
			if cs.App {
				return
			}
			for j, p := range asked[i] {
				number := map[string]int{"tcp": tcp, "udp": udp}[p.proto]
				open := p.proto == "icmp" || cs.Opens.Has(number, p.port)
				switch {
				case open && !p.answered():
					t.Errorf("open, and not answered: %s", p)
				case !open && !p.dropped():
					t.Errorf("closed, and not dropped: %s", p)
				case !open:
					for _, control := range controls {
						if !control[j].answered() {
							t.Errorf("closed, and its positive control isn't answered: %s", control[j])
						}
					}
				}
			}
			if !back[i][0].dropped() {
				t.Errorf("closed, and not dropped: %s", back[i][0])
			}
			for _, control := range back[i][1:] {
				if !control.answered() {
					t.Errorf("closed, and its positive control isn't answered: %s", control)
				}
			}
		})
	}
	return true
}

// LogBadRules logs what a control plane makes of each rule tailsuite refuses,
// for decision 0055's table. It fails nothing: they're refused either way.
func LogBadRules(t *testing.T, ask func(policy []byte) string) {
	t.Helper()
	bad := BadRules()
	answers := make([]string, len(bad))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, b := range bad {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			answers[i] = ask(b.Policy())
		})
	}
	wg.Wait()
	for i, b := range bad {
		t.Logf("%s {%s}: %s", b.Section, b.Fields, answers[i])
	}
}

// each runs do on every probe at once, and waits for them all.
func each(ps []*probe, do func(*probe)) {
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Go(func() { do(p) })
	}
	wg.Wait()
}
