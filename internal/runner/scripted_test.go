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
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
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
	// filter admits: "laptop>db:5432", or "laptop>dns:53/udp". A ping gets
	// through wherever any of them does. A node always reaches itself.
	open []string
	// answer, reply and filter, if set, replace the script for what they
	// return. reply sees the whole spec.
	answer func(from, to string, port int) *agent.ProbeResult
	reply  func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult
	filter func(node string) (*engine.Filter, error)
	// ssh are the nodes that run Tailscale's SSH server, and logins what their
	// SSH policy lets in: "laptop>server root". What reaches port 22 of one, by
	// open, gets the server's first line, and its login is accepted or denied by
	// this. A server never answers its own node.
	ssh    []string
	logins []string
	// server, if set, replaces what a node's client says of its SSH server.
	server func(node string) (*engine.SSHServer, error)
	// unmade are the accounts a node can't have, "server ops", and accounts, if
	// set, is how its agent answers when asked for some.
	unmade   []string
	accounts func(node string, names []string) (made []agent.Account, err string)
	// holds, if set, is the address a node's agent says it has on the
	// tailnet interface, in place of the one the lab gave it. Where that's "",
	// the agent can't say.
	holds map[string]string
	// machines are behind routers, which are nodes. What reaches one is in open,
	// and so in its router's filter. forwards, if set, is what a router's kernel
	// says when it's asked.
	machines []engine.LANNode
	forwards func(router string) error
	// A machine called internet and on no LAN is the lab's stand-in, and its router the
	// exit node. On a LAN it's a machine like any other.
	// exitRoute and usesExit, if set, are what the exit node's own network map and a
	// device's settings say.
	exitRoute func() error
	usesExit  func(from string) error
	// hang are paths whose probe never answers.
	hang []string
	// unopened are the listeners a node can't open: "db:6379".
	unopened []string
	// slow, if set, is how long a node's agent takes over a request, and
	// reading what a read of a node's filter does before it gives an answer.
	slow    func(node, op string) time.Duration
	reading func(ctx context.Context, node string) error
	// stops, if set, says whether a node's agent stops for good on being
	// sent a request, and loses whether its session is lost there.
	stops, loses func(node, op string) bool
	// stalls, if set, says whether the session a request comes on answers
	// nothing from then on, and doesn't end with its input. The agent goes on,
	// so another session with it works.
	stalls func(node, op string) bool

	mu   sync.Mutex
	sets map[string][][]agent.Listener // each set a node was asked for
	log  []string
	sent []sentProbe
	// opened is how many sessions each node was asked for.
	opened map[string]int
	// wanted are the listeners each node was last told to have.
	wanted map[string][]agent.Listener
	gens   map[string]uint64
	mute   map[string]bool
	halted map[string]bool
}

// sentProbe is one probe the runner asked for.
type sentProbe struct {
	from, to string
	spec     agent.ProbeSpec
}

func (s *scripted) RunID() string { return "0a1b2c3d" }
func (s *scripted) CreateNetwork(context.Context, sandbox.NetworkSpec) (sandbox.Network, error) {
	return sandbox.Network{}, nil
}
func (s *scripted) StartNode(context.Context, sandbox.NodeSpec) (sandbox.Node, error) {
	return sandbox.Node{}, nil
}
func (s *scripted) Teardown(context.Context) error { return nil }

// scriptedMarker is the port of the marker that a router's filter has for each
// machine it serves.
const scriptedMarker = 41001

func (s *scripted) Machines() []engine.LANNode {
	return slices.DeleteFunc(slices.Clone(s.machines), isScriptedInternet)
}
func (s *scripted) Internet() (engine.LANNode, bool) {
	if i := slices.IndexFunc(s.machines, isScriptedInternet); i >= 0 {
		return s.machines[i], true
	}
	return engine.LANNode{}, false
}
func isScriptedInternet(m engine.LANNode) bool { return m.Name == model.Internet && m.LAN == "" }
func (s *scripted) ExitRouteOn(ctx context.Context) error {
	s.note("exit route")
	if s.exitRoute == nil {
		return ctx.Err()
	}
	return s.exitRoute()
}
func (s *scripted) UsesExit(ctx context.Context, n engine.Node) error {
	s.note("uses exit %s", n.Name)
	if s.usesExit == nil {
		return ctx.Err()
	}
	return s.usesExit(n.Name)
}
func (s *scripted) Serves(f engine.Filter, m engine.LANNode) bool {
	return f.HasMachineMarker(scriptedMarker, m.IPv4)
}
func (s *scripted) Forwards(ctx context.Context, m engine.LANNode) error {
	s.note("forwards %s", m.Router)
	if s.forwards == nil {
		return ctx.Err()
	}
	return s.forwards(m.Router)
}

// machine is a machine by its name, and its place, or -1.
func (s *scripted) machine(name string) (int, engine.LANNode) {
	i := slices.IndexFunc(s.machines, func(m engine.LANNode) bool { return m.Name == name })
	if i < 0 {
		return i, engine.LANNode{}
	}
	return i, s.machines[i]
}

// addr6 is a node's other address, with the same last number.
func (s *scripted) addr6(name string) netip.Addr {
	b := netip.MustParseAddr("fd7a:115c:a1e0::").As16()
	b[15] = s.addr(name).As4()[3]
	return netip.AddrFrom16(b)
}

func (s *scripted) addr(node string) netip.Addr {
	if i, m := s.machine(node); i >= 0 {
		return m.IPv4
	}
	return netip.AddrFrom4([4]byte{100, 64, 0, byte(slices.Index(s.nodes, node) + 1)}) //nolint:gosec // G115: a scripted lab has a handful of nodes
}

func (s *scripted) Nodes() []engine.Node {
	var out []engine.Node
	for _, n := range s.nodes {
		out = append(out, engine.Node{Name: n, IPv4: s.addr(n), IPv6: s.addr6(n), Sandbox: sandbox.Node{Name: n, ID: n}, SSH: slices.Contains(s.ssh, n)})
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
	if s.reading != nil {
		if err := s.reading(ctx, n.Name); err != nil {
			return engine.Filter{}, err
		}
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
	for _, m := range s.machines {
		if m.Router == n.Name {
			f.Rules = append(f.Rules, engine.FilterRule{SrcIPs: []string{"192.0.2.77"}, IPProto: []int{6},
				DstPorts: []engine.DstPort{{IP: m.IPv4.String() + "/32", Ports: engine.PortRange{First: scriptedMarker, Last: scriptedMarker}}}})
		}
	}
	for _, p := range s.open {
		c := path(p)
		if _, m := s.machine(c.To); c.To == n.Name || m.Router == n.Name {
			port := uint16(c.Port) //nolint:gosec // G115: the tests' own
			f.Rules = append(f.Rules, engine.FilterRule{SrcIPs: []string{s.addr(c.From).String()}, IPProto: []int{map[string]int{"tcp": 6, "udp": 17}[c.Protocol]},
				DstPorts: []engine.DstPort{{IP: s.addr(c.To).String(), Ports: engine.PortRange{First: port, Last: port}}}})
		}
	}
	return f, nil
}

func (s *scripted) SSHServer(ctx context.Context, n engine.Node) (engine.SSHServer, error) {
	s.note("ssh server %s", n.Name)
	if err := ctx.Err(); err != nil {
		return engine.SSHServer{}, err
	}
	if s.server != nil {
		if got, err := s.server(n.Name); got != nil || err != nil {
			if err != nil {
				return engine.SSHServer{}, err
			}
			return *got, nil
		}
	}
	out := engine.SSHServer{On: slices.Contains(s.ssh, n.Name), Current: true}
	for _, l := range s.logins {
		if p, user, _ := strings.Cut(l, " "); strings.HasSuffix(p, ">"+n.Name) {
			from, _, _ := strings.Cut(p, ">")
			out.Policy.Rules = append(out.Policy.Rules, engine.SSHRule{Principals: []map[string]any{{"nodeIP": s.addr(from).String()}},
				Users: map[string]string{user: user}, Action: &engine.SSHAction{Accept: true}})
		}
	}
	return out, nil
}

// onSSH is how a node that runs Tailscale's SSH server answers what reaches it.
func (s *scripted) onSSH(from, to, user string) agent.ProbeResult {
	switch {
	case from == to:
		return agent.ProbeResult{Outcome: agent.Refused, Detail: "connection refused"}
	case user == "" || slices.Contains(s.logins, from+">"+to+" "+user):
		return agent.ProbeResult{Outcome: agent.Success, Connected: true}
	}
	return agent.ProbeResult{Outcome: agent.Denied, Connected: true, Detail: "tailscale: tailnet policy does not permit you to SSH to this node"}
}

func (s *scripted) probe(from string, spec agent.ProbeSpec) agent.ProbeResult {
	to := s.nameOf(spec.Host)
	if s.answer != nil {
		if res := s.answer(from, to, spec.Port); res != nil {
			return *res
		}
	}
	if s.reply != nil {
		if res := s.reply(from, to, spec); res != nil {
			return *res
		}
	}
	_, m := s.machine(to)
	through := from == to || from == m.Router || slices.ContainsFunc(s.open, func(p string) bool {
		c := path(p)
		if c.From != from || c.To != to {
			return false
		}
		return spec.Proto == "icmp" || (c.Port == spec.Port && (c.Protocol == "udp") == (spec.Proto == "udp"))
	})
	switch {
	case through && spec.Proto == agent.ProtoSSH && slices.Contains(s.ssh, to):
		return s.onSSH(from, to, spec.User)
	case through && spec.Proto == "icmp":
		return agent.ProbeResult{Outcome: agent.Success, Sent: 1}
	case through && spec.Proto == "udp":
		return agent.ProbeResult{Outcome: agent.Success, Sent: 1, Peer: to}
	case through:
		return agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: to}
	case spec.Proto == "icmp":
		return agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: "no reply to 3 pings in 3s"}
	case spec.Proto == "udp":
		return agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: "no reply to 3 datagrams in 3s: a timeout, not a refusal"}
	}
	return agent.ProbeResult{Outcome: agent.Timeout, Detail: "i/o timeout"}
}

// probes are the probes the runner asked for so far.
func (s *scripted) probes() []sentProbe {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sent)
}

// Exec is a node's agent, for as long as its session lasts.
func (s *scripted) Exec(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	s.mu.Lock()
	if s.opened == nil {
		s.opened = map[string]int{}
	}
	s.opened[node.Name]++
	s.mu.Unlock()
	stalled := false
	over := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(over)
	var out sync.Mutex
	send := func(r agent.Response) {
		if s.isStopped(node.Name) {
			return
		}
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
		if s.stops != nil && s.stops(node.Name, req.Op) {
			s.stop(node.Name)
		}
		if s.stalls != nil && s.stalls(node.Name, req.Op) {
			stalled = true
		}
		if stalled || s.isStopped(node.Name) {
			continue
		}
		if s.loses != nil && s.loses(node.Name, req.Op) {
			return 137, nil
		}
		answer := func(r agent.Response) {
			if s.slow != nil {
				time.Sleep(s.slow(node.Name, req.Op))
			}
			send(r)
		}
		resp := agent.Response{ID: req.ID}
		switch req.Op {
		case agent.OpHello:
			s.note("hello %s", node.Name)
			holds := s.addr(node.Name)
			if a, ok := s.holds[node.Name]; ok {
				holds, _ = netip.ParseAddr(a)
			}
			if a, ok := s.holds[node.Name]; ok && a == "" && s.count("hello "+node.Name) > 1 { // the first opens the session
				resp.Error = "a scripted failure"
				break
			}
			addrs := map[string][]netip.Addr{"eth0": {s.addr(node.Name)}, "tailscale0": {holds}}
			if i, _ := s.machine(node.Name); i >= 0 {
				addrs = map[string][]netip.Addr{"eth0": {holds}}
			}
			for _, m := range s.machines {
				if m.Router == node.Name {
					addrs["eth1"] = []netip.Addr{m.RouterIP}
				}
			}
			resp.Hello = &agent.Hello{Version: agent.ProtocolVersion, Node: node.Name, Addrs: addrs}
		case agent.OpAccounts:
			s.note("accounts %s %s", node.Name, strings.Join(req.Names, ","))
			if s.accounts != nil {
				resp.Accounts, resp.Error = s.accounts(node.Name, req.Names)
				break
			}
			for _, name := range req.Names {
				a := agent.Account{Name: name, Exists: !slices.Contains(s.unmade, node.Name+" "+name)}
				if !a.Exists {
					a.Detail = "adduser: a scripted failure"
				}
				resp.Accounts = append(resp.Accounts, a)
			}
		case agent.OpSetListeners, agent.OpListeners:
			s.note("%s %s", req.Op, node.Name)
			s.mu.Lock()
			if req.Op == agent.OpSetListeners {
				if s.wanted == nil {
					s.wanted = map[string][]agent.Listener{}
				}
				s.wanted[node.Name] = req.Want
				s.setLocked(node.Name, req.Want)
			}
			resp.Generation = s.gens[node.Name]
			if sets := s.sets[node.Name]; len(sets) > 0 {
				for _, l := range sets[len(sets)-1] {
					if l.Proto != agent.ProtoUDP && slices.Contains(s.unopened, fmt.Sprintf("%s:%d", node.Name, l.Port)) {
						if req.Op == agent.OpSetListeners { // as the agent does, which only lists after that
							resp.Error = "listen: address already in use"
						}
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
				s.mu.Lock()
				s.sent = append(s.sent, sentProbe{node.Name, s.nameOf(req.Probe.Host), *req.Probe})
				s.mu.Unlock()
				if slices.Contains(s.hang, path) {
					select {
					case <-over:
					case <-ctx.Done():
					}
					return
				}
				res := s.probe(node.Name, *req.Probe)
				resp.Probe = &res
				answer(resp)
			})
			continue
		}
		// Like the real agent, never keep the next request waiting on a
		// reply: the client may be sending one, and not reading.
		wg.Go(func() { answer(resp) })
	}
	if stalled || s.isStopped(node.Name) {
		<-ctx.Done()
		return -1, fmt.Errorf("exec in node %s: %w", node.Name, ctx.Err())
	}
	return 0, nil
}

// stop makes a node's agent answer nothing from now on, on any session, and
// keep its sessions open when their input ends. It's what a real one does
// under SIGSTOP (0061).
func (s *scripted) stop(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.halted == nil {
		s.halted = map[string]bool{}
	}
	s.halted[node] = true
}

func (s *scripted) isStopped(node string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.halted[node]
}

func (s *scripted) nameOf(host string) string {
	for _, n := range s.nodes {
		if s.addr(n).String() == host {
			return n
		}
	}
	for _, m := range s.machines {
		if m.IPv4.String() == host {
			return m.Name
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
		lab.Devices[n] = project.LabDevice{SSH: slices.Contains(s.ssh, n)}
	}
	if in, ok := s.Internet(); ok { // the project has it, also when the lab lacks that node
		lab.Devices[in.Router] = project.LabDevice{SSH: slices.Contains(s.ssh, in.Router), ExitNode: true}
	}
	return Config{Sandbox: s, Lab: s, Engine: "scripted", Version: "scripted 0", Project: &project.Project{Lab: lab},
		Options: suite.Options{Profile: "default"}, Matrix: &suite.Matrix{Cells: cells}}
}

// path is a planned cell, from "laptop>db:5432", over TCP, or
// "laptop>dns:53/udp". Its needs say how the engine's copy of the policy
// treats the pair: none is an exact copy.
func path(p string, needs ...suite.Needs) suite.Cell {
	from, rest, _ := strings.Cut(p, ">")
	rest, proto, ok := strings.Cut(rest, "/")
	if !ok {
		proto = "tcp"
	}
	c := suite.Cell{Protocol: proto}
	c.From, c.Probe = from, proto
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
	// Whatever the test is about, nothing the runner sends may leave the
	// tailnet (0049), but for a router's control of a machine on its own LAN.
	s := cfg.Sandbox.(*scripted)
	for _, p := range s.probes() {
		via := "tailscale0"
		if _, m := s.machine(p.to); m.Router == p.from {
			via = "eth1"
		}
		if p.spec.Via != via {
			t.Errorf("the %s probe from %s to %s:%d isn't held to the tailnet: via %q", p.spec.Proto, p.from, p.to, p.spec.Port, p.spec.Via)
		}
	}
	return run
}

// cellAt finds a run's cell by its path, as path reads it.
func cellAt(t *testing.T, run *Run, p string) CellResult {
	t.Helper()
	if run.Matrix == nil {
		t.Fatal("the run has no matrix")
	}
	want := path(p)
	i := slices.IndexFunc(run.Matrix.Cells, func(c CellResult) bool {
		return c.From == want.From && c.To == want.To && c.Port == want.Port && c.Protocol == want.Protocol
	})
	if i < 0 {
		t.Fatalf("no cell %s in %+v", p, run.Matrix.Cells)
	}
	return run.Matrix.Cells[i]
}

var errScripted = errors.New("scripted failure")
