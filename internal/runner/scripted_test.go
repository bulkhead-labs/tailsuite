package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// scripted is a sandbox and its lab in one, whose agents answer from a
// script. It checks what the runner does with an answer, in what order, and
// when something fails. It's never evidence for a verdict: the integration
// tests are, with real traffic (0001).
type scripted struct {
	nodes []string
	// open are the paths that get through, and that the destination's
	// filter admits: "laptop>db:5432". A node always reaches itself.
	open []string
	// answer and filter, if set, replace the script for what they return.
	answer func(from, to string, port int) *agent.ProbeResult
	filter func(node string) (*engine.Filter, error)
	// hang are paths whose probe never answers.
	hang []string
	// unopened are the listeners a node can't open: "db:6379".
	unopened []string

	mu   sync.Mutex
	sets map[string][][]agent.Listener // each set a node was asked for
	log  []string
	gens map[string]uint64
	mute map[string]bool
}

func (s *scripted) RunID() string { return "0a1b2c3d" }
func (s *scripted) CreateNetwork(context.Context, sandbox.NetworkSpec) (sandbox.Network, error) {
	return sandbox.Network{}, nil
}
func (s *scripted) StartNode(context.Context, sandbox.NodeSpec) (sandbox.Node, error) {
	return sandbox.Node{}, nil
}
func (s *scripted) Teardown(context.Context) error { return nil }

func (s *scripted) addr(node string) netip.Addr {
	return netip.AddrFrom4([4]byte{100, 64, 0, byte(slices.Index(s.nodes, node) + 1)}) //nolint:gosec // G115: a scripted lab has a handful of nodes
}

func (s *scripted) Nodes() []engine.Node {
	var out []engine.Node
	for _, n := range s.nodes {
		out = append(out, engine.Node{Name: n, IPv4: s.addr(n), Sandbox: sandbox.Node{Name: n, ID: n}})
	}
	return out
}

func (s *scripted) note(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, fmt.Sprintf(format, args...))
}

// count is how many notes start with prefix.
func (s *scripted) count(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func (s *scripted) CompiledFilter(ctx context.Context, n engine.Node) (engine.Filter, error) {
	s.note("filter %s", n.Name)
	if err := ctx.Err(); err != nil {
		return engine.Filter{}, err
	}
	if s.filter != nil {
		if f, err := s.filter(n.Name); f != nil || err != nil {
			if err != nil {
				return engine.Filter{}, err
			}
			return *f, nil
		}
	}
	var f engine.Filter
	for _, path := range s.open {
		from, rest, _ := strings.Cut(path, ">")
		var to string
		var port uint16
		if _, err := fmt.Sscanf(strings.Replace(rest, ":", " ", 1), "%s %d", &to, &port); err != nil {
			return f, err
		}
		if to == n.Name {
			f.Rules = append(f.Rules, engine.FilterRule{SrcIPs: []string{s.addr(from).String()},
				DstPorts: []engine.DstPort{{IP: s.addr(to).String(), Ports: engine.PortRange{First: port, Last: port}}}})
		}
	}
	return f, nil
}

func (s *scripted) probe(from string, spec agent.ProbeSpec) agent.ProbeResult {
	to := ""
	for _, n := range s.nodes {
		if s.addr(n).String() == spec.Host {
			to = n
		}
	}
	if s.answer != nil {
		if res := s.answer(from, to, spec.Port); res != nil {
			return *res
		}
	}
	if from == to || slices.Contains(s.open, fmt.Sprintf("%s>%s:%d", from, to, spec.Port)) {
		return agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: to}
	}
	return agent.ProbeResult{Outcome: agent.Timeout, Detail: "i/o timeout"}
}

// Exec is a node's agent, for as long as its session lasts.
func (s *scripted) Exec(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	over := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(over)
	var out sync.Mutex
	send := func(r agent.Response) {
		b, _ := json.Marshal(r)
		out.Lock()
		defer out.Unlock()
		_, _ = spec.Stdout.Write(append(b, '\n'))
	}
	in := bufio.NewScanner(spec.Stdin)
	for in.Scan() {
		var req agent.Request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			return -1, err
		}
		resp := agent.Response{ID: req.ID}
		switch req.Op {
		case agent.OpHello:
			resp.Hello = &agent.Hello{Version: agent.ProtocolVersion, Node: node.Name}
		case agent.OpSetListeners, agent.OpListeners:
			s.note("%s %s", req.Op, node.Name)
			s.mu.Lock()
			if req.Op == agent.OpSetListeners {
				s.setLocked(node.Name, req.Want)
			}
			resp.Generation = s.gens[node.Name]
			if sets := s.sets[node.Name]; len(sets) > 0 {
				for _, l := range sets[len(sets)-1] {
					if slices.Contains(s.unopened, fmt.Sprintf("%s:%d", node.Name, l.Port)) {
						resp.Error = "listen: address already in use"
						continue
					}
					resp.Listeners = append(resp.Listeners, l)
				}
			}
			mute := s.mute[node.Name]
			s.mu.Unlock()
			if mute {
				continue
			}
		case agent.OpProbe:
			wg.Go(func() {
				path := fmt.Sprintf("%s>%s:%d", node.Name, s.nameOf(req.Probe.Host), req.Probe.Port)
				s.note("probe %s", path)
				if slices.Contains(s.hang, path) {
					select {
					case <-over:
					case <-ctx.Done():
					}
					return
				}
				res := s.probe(node.Name, *req.Probe)
				resp.Probe = &res
				send(resp)
			})
			continue
		}
		send(resp)
	}
	return 0, nil
}

func (s *scripted) nameOf(host string) string {
	for _, n := range s.nodes {
		if s.addr(n).String() == host {
			return n
		}
	}
	return host
}

// setLocked notes what a node was asked to listen on. The generation moves
// when that changes, as an agent's does.
func (s *scripted) setLocked(node string, want []agent.Listener) {
	if s.sets == nil {
		s.sets = map[string][][]agent.Listener{}
	}
	if s.gens == nil {
		s.gens = map[string]uint64{}
	}
	var last []agent.Listener
	if n := len(s.sets[node]); n > 0 {
		last = s.sets[node][n-1]
	}
	if !slices.Equal(last, want) {
		s.gens[node]++
	}
	s.sets[node] = append(s.sets[node], want)
}

// moveListeners is another process declaring a different set on a node.
func (s *scripted) moveListeners(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gens == nil {
		s.gens = map[string]uint64{}
	}
	s.gens[node]++
}

// muteListeners makes a node's agent stop saying what it listens on, though
// its session stays open.
func (s *scripted) muteListeners(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mute = map[string]bool{node: true}
}

func (s *scripted) config(cells ...suite.Cell) Config {
	lab := project.Lab{Devices: map[string]project.LabDevice{}}
	for _, n := range s.nodes {
		lab.Devices[n] = project.LabDevice{}
	}
	return Config{Sandbox: s, Lab: s, Engine: "scripted", Version: "scripted 0", Project: &project.Project{Lab: lab},
		Options: suite.Options{Profile: "default"}, Matrix: &suite.Matrix{Cells: cells}}
}

// path is a planned cell, from "laptop>db:5432". Its needs say how the
// engine's copy of the policy treats the pair: none is an exact copy.
func path(p string, needs ...suite.Needs) suite.Cell {
	from, rest, _ := strings.Cut(p, ">")
	c := suite.Cell{Protocol: "tcp"}
	c.From, c.Probe = from, "tcp"
	if _, err := fmt.Sscanf(strings.Replace(rest, ":", " ", 1), "%s %d", &c.To, &c.Port); err != nil {
		panic(err)
	}
	for _, n := range needs {
		c.Needs = n
	}
	return c
}

// Two ways the engine's copy isn't exact for a pair: a whole rule left out,
// past which an open path is still proven, and anything else.
var (
	ruleLeftOut = suite.Needs{
		Refused:      []string{"headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for"},
		Refusals:     []suite.Refusal{{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/2", Change: "leaves out"}},
		OpenProvable: true,
	}
	conditionRemoved = suite.Needs{
		Refused:  []string{"headscale's copy of the policy leaves out /grants/0/srcPosture (posture): headscale has no posture"},
		Refusals: []suite.Refusal{{Engine: "headscale", Capability: engine.Posture, Rule: "/grants/0/srcPosture", Change: "leaves out"}},
	}
)

func execute(t *testing.T, cfg Config, planned ...suite.Planned) *Run {
	t.Helper()
	run, err := Execute(t.Context(), cfg, planned)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// cellAt finds a run's cell by its path, "laptop>db:5432".
func cellAt(t *testing.T, run *Run, p string) CellResult {
	t.Helper()
	if run.Matrix == nil {
		t.Fatal("the run has no matrix")
	}
	want := path(p)
	i := slices.IndexFunc(run.Matrix.Cells, func(c CellResult) bool {
		return c.From == want.From && c.To == want.To && c.Port == want.Port
	})
	if i < 0 {
		t.Fatalf("no cell %s in %+v", p, run.Matrix.Cells)
	}
	return run.Matrix.Cells[i]
}

var errScripted = errors.New("scripted failure")
