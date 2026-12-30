package portforms

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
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
	// Marker is the port of the readiness marker the lab started with.
	Marker uint16
	// Lower makes the engine's copy of a policy, as a run does.
	Lower func(policy []byte) ([]byte, error)
	// Ask and Set take the engine's copy.
	Ask Ask
	// Set saves a policy, and waits for nothing.
	Set func(ctx context.Context, policy []byte) error
	// Netmap reads a node's network map, its compiled filter included.
	Netmap func(ctx context.Context, name string) (engine.Netmap, error)
}

// Ask asks a control plane whether it takes a policy, and changes nothing.
// rejected is what it said against it. An error is no answer, which says
// nothing about the policy.
type Ask func(ctx context.Context, policy []byte) (rejected string, err error)

// Node is one of the lab's devices.
type Node struct {
	Sandbox sandbox.Node
	IPv4    netip.Addr
}

const (
	probeTimeout = 3 * time.Second
	// The most each step may take. With a deadline on the whole check, a step
	// gets no more than its share of what's left (share).
	askBound   = time.Minute
	roundBound = time.Minute
	aloneBound = 2 * time.Minute
	readyBound = time.Minute
	// A tunnel's first packets can wait for a WireGuard handshake, and its
	// peer for the network map.
	tunnelBound = 45 * time.Second
	badBound    = 2 * time.Minute
)

// share bounds one of n steps still to come: it gets at most its equal part
// of the time that's left, so that one that never ends can't use up the
// others'. What a quick step leaves goes to those after it.
func share(ctx context.Context, n int, most time.Duration) (context.Context, context.CancelFunc) {
	if d, ok := ctx.Deadline(); ok {
		most = min(most, time.Until(d)/time.Duration(n))
	}
	return context.WithTimeout(ctx, most)
}

type checker struct {
	Lab
	// probe runs a probe from a device. An error means its result was lost.
	probe  func(ctx context.Context, from string, spec agent.ProbeSpec) (agent.ProbeResult, error)
	report func(c Case, problems []string) // once for each case; no problems is proven
	log    func(format string, args ...any)
}

// Check proves every case on a lab: what the target's compiled filter holds
// for it, and what TCP, UDP and a ping do. A deny counts only with two
// positive controls, over the same protocol and port: control gets through,
// and the target answers itself.
//
// One case's odd answer costs only that case. What can't be finished in a
// round is tried once more alone, after every round, and fails if it can't be
// finished then either.
func Check(ctx context.Context, t *testing.T, lab Lab, cases []Case) {
	t.Helper()
	sessions := map[string]*control.Session{}
	for name, n := range lab.Nodes {
		s, err := control.Start(ctx, lab.Sandbox, n.Sandbox)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		sessions[name] = s
	}
	var listen []agent.Listener
	for _, p := range Ports {
		listen = append(listen, agent.Listener{Proto: "tcp", Port: int(p)}, agent.Listener{Proto: "udp", Port: int(p)})
	}
	if _, _, err := sessions[Target].SetListeners(ctx, listen); err != nil {
		t.Fatal(err)
	}
	c := &checker{
		Lab: lab,
		probe: func(ctx context.Context, from string, spec agent.ProbeSpec) (agent.ProbeResult, error) {
			return sessions[from].Probe(ctx, spec)
		},
		report: func(cs Case, problems []string) {
			t.Run(cs.Name(), func(t *testing.T) {
				for _, p := range problems {
					t.Error(p)
				}
			})
		},
		log: t.Logf,
	}
	c.run(ctx, cases)
}

// outcome is what one try at a case came to. It's proven only with no
// problems and nothing unfinished.
type outcome struct {
	problems []string
	// unfinished is why the try couldn't settle the case, if it couldn't.
	unfinished string
}

func (o *outcome) problem(format string, args ...any) {
	o.problems = append(o.problems, fmt.Sprintf(format, args...))
}

func (c *checker) run(ctx context.Context, cases []Case) {
	type try struct {
		Case
		first outcome
	}
	var again []try
	rounds := Rounds(c.taken(ctx, cases))
	for i, round := range rounds {
		rctx, cancel := share(ctx, len(rounds)-i, roundBound)
		out := c.round(rctx, round)
		cancel()
		for j, cs := range round {
			if out[j].unfinished == "" {
				c.report(cs, out[j].problems)
				continue
			}
			c.log("%s: not settled in its round, so it's tried again alone: %s", cs.Name(), strings.Join(append(out[j].problems, out[j].unfinished), "; "))
			again = append(again, try{cs, out[j]})
		}
	}
	for i, a := range again {
		actx, cancel := share(ctx, len(again)-i, aloneBound)
		out := c.round(actx, []Case{a.Case})[0]
		cancel()
		// What the first try found wrong stays wrong.
		problems := append(a.first.problems, out.problems...)
		if out.unfinished != "" {
			problems = append(problems, "not proven, in its round: "+a.first.unfinished, "not proven, alone: "+out.unfinished)
		}
		c.report(a.Case, problems)
	}
}

// taken is the cases to try: those the control plane takes, and those it gave
// no answer for. One it rejects is reported and left out, so that it doesn't
// stop the others in its round from being saved.
func (c *checker) taken(ctx context.Context, cases []Case) []Case {
	ctx, cancel := share(ctx, 2, askBound)
	defer cancel()
	ask := func(cases ...Case) string {
		pol, err := c.Lower(Policy(cases))
		if err != nil {
			return "tailsuite makes no copy of it: " + err.Error()
		}
		rejected, err := c.Ask(ctx, pol)
		if err != nil {
			c.log("no answer on whether the control plane takes %s, so it's tried: %v", names(cases), err)
			return ""
		}
		return rejected
	}
	var out []Case
	for _, round := range Rounds(cases) {
		if ask(round...) == "" {
			out = append(out, round...)
			continue
		}
		for _, one := range round {
			if rejected := ask(one); rejected != "" {
				c.report(one, []string{"the control plane doesn't take it: " + rejected})
				continue
			}
			out = append(out, one)
		}
	}
	return out
}

func names(cases []Case) string {
	var out []string
	for _, cs := range cases {
		out = append(out, cs.Name())
	}
	return strings.Join(out, ", ")
}

// probe is one probe, and what it did.
type probe struct {
	from, to, proto string
	port            uint16
	agent.ProbeResult
	// lost says its result never came back, which proves nothing either way.
	lost bool
}

func (c *checker) send(ctx context.Context, p *probe) {
	// The agent stops at probeTimeout by itself. The rest is for its answer.
	ctx, cancel := context.WithTimeout(ctx, 2*probeTimeout)
	defer cancel()
	r, err := c.probe(ctx, p.from, agent.ProbeSpec{
		Proto: p.proto, Host: c.Nodes[p.to].IPv4.String(), Port: int(p.port), Via: engine.TailnetInterface, Timeout: agent.Duration(probeTimeout),
	})
	if p.lost = err != nil; p.lost {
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

// round tries one case for each source, all at once.
func (c *checker) round(ctx context.Context, round []Case) []outcome {
	out := make([]outcome, len(round))
	// left are the cases that still need traffic.
	var left []int
	for i := range round {
		left = append(left, i)
	}
	stop := func(format string, args ...any) []outcome {
		for _, i := range left {
			out[i].unfinished = fmt.Sprintf(format, args...)
		}
		return out
	}
	// drop leaves out the cases the function settles, or can't.
	drop := func(settled func(i int) bool) { left = slices.DeleteFunc(left, settled) }

	if ctx.Err() != nil {
		return stop("no time was left for it")
	}
	// A port no earlier policy's marker had, even one whose request timed out
	// and that the control plane saved later.
	c.Marker++
	marker := c.Marker
	pol, err := c.Lower(Policy(round))
	if err != nil {
		return stop("tailsuite's copy: %v", err)
	}
	if pol, _, err = engine.WithMarker(pol, marker); err != nil {
		return stop("the readiness marker: %v", err)
	}
	sctx, cancel := share(ctx, 2, roundBound)
	err = c.Set(sctx, pol)
	cancel()
	if err != nil {
		return stop("the policy wasn't saved: %v", err)
	}
	notReady := c.ready(ctx, marker)
	holds := func(name string) (engine.Filter, error) {
		nm, err := c.Netmap(ctx, name)
		if err == nil && !nm.Filter.HasMarker(marker) {
			err = errors.New("its filter isn't this policy's")
		}
		if err != nil {
			return engine.Filter{}, errors.Join(fmt.Errorf("%s: %w", name, err), notReady)
		}
		return nm.Filter, nil
	}
	target, err := holds(Target)
	if err != nil {
		return stop("%v", err)
	}
	// From here the target enforces this policy, so what doesn't get ready
	// matters only to the cases whose probes and controls then fail.
	drop(func(i int) bool {
		cs := round[i]
		got := Compiled(target, c.Nodes[Sources[i]].IPv4, c.Nodes[Target].IPv4)
		if !got.Equal(cs.Opens) {
			out[i].problem("the target's filter opens %v, want %v: %+v", got, cs.Opens, target.Rules)
		}
		// With nothing open there's no tunnel, and so no traffic to judge.
		if cs.App || len(got) == 0 {
			return true
		}
		if notReady != nil {
			// The source's own filter is what stops the ping back to it.
			if _, err := holds(Sources[i]); err != nil {
				out[i].unfinished = err.Error()
				return true
			}
		}
		return false
	})
	if len(left) == 0 {
		return out
	}

	// Each tunnel is brought up from one end only: when both ends of one
	// that's down send at once, neither gets through for 5 s (#155). Every
	// case with a rule on the network lets a ping through, so this says no
	// more than the filter already does.
	first := &probe{from: Control, to: Target, proto: "icmp"}
	up := []*probe{first}
	tunnels := map[int][]*probe{}
	for _, i := range left {
		tunnels[i] = []*probe{{from: Control, to: Sources[i], proto: "icmp"}, {from: Sources[i], to: Target, proto: "icmp"}}
		up = append(up, tunnels[i]...)
	}
	tctx, cancel := share(ctx, 2, tunnelBound)
	each(up, func(p *probe) {
		for {
			if c.send(tctx, p); p.answered() || tctx.Err() != nil {
				return
			}
			select {
			case <-tctx.Done():
			case <-time.After(250 * time.Millisecond):
			}
		}
	})
	cancel()
	if !first.answered() {
		return stop("no tunnel: %s", first)
	}
	drop(func(i int) bool {
		for _, p := range tunnels[i] {
			if !p.answered() {
				out[i].unfinished = fmt.Sprintf("no tunnel: %s", p)
				return true
			}
		}
		return false
	})
	if len(left) == 0 {
		return out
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
	asked := map[int][]*probe{}
	back := map[int][]*probe{}
	for _, i := range left {
		s := Sources[i]
		asked[i] = ask(s)
		// No rule goes back, so the target can't ping the source, which
		// answers control and itself.
		back[i] = []*probe{add(Target, s, "icmp", 0), add(Control, s, "icmp", 0), add(s, s, "icmp", 0)}
	}
	each(all, func(p *probe) { c.send(ctx, p) })
	// A policy saved late, after its request had timed out, would have
	// changed what the probes met.
	if _, err := holds(Target); err != nil {
		return stop("after the probes: %v", err)
	}

	for _, i := range left {
		o := &out[i]
		closed := func(p *probe, controls ...*probe) {
			if !p.dropped() {
				o.problem("closed, and not dropped: %s", p)
			}
			for _, control := range controls {
				if !control.answered() {
					o.unfinished = fmt.Sprintf("closed, and its positive control isn't answered: %s", control)
				}
			}
		}
		for j, p := range asked[i] {
			number := map[string]int{"tcp": tcp, "udp": udp}[p.proto]
			switch open := p.proto == "icmp" || round[i].Opens.Has(number, p.port); {
			case p.lost:
				o.unfinished = fmt.Sprintf("a probe's result was lost: %s", p)
			case !open:
				closed(p, controls[0][j], controls[1][j])
			case !p.answered():
				o.problem("open, and not answered: %s", p)
			}
		}
		if p := back[i][0]; p.lost {
			o.unfinished = fmt.Sprintf("a probe's result was lost: %s", p)
		} else {
			closed(p, back[i][1:]...)
		}
	}
	return out
}

// ready waits until every node shows the policy whose marker is on port, for
// half of the round's time at most.
func (c *checker) ready(ctx context.Context, port uint16) error {
	w := engine.Wait{Bound: readyBound, Poll: 250 * time.Millisecond}
	if d, ok := ctx.Deadline(); ok {
		w.Bound = min(w.Bound, (time.Until(d) / 2).Round(time.Millisecond))
	}
	var nodes []engine.Node
	for _, d := range Devices() {
		nodes = append(nodes, engine.Node{Name: d})
	}
	return engine.WaitReady(ctx, nodes, func(ctx context.Context, i int) (engine.Netmap, error) {
		return c.Netmap(ctx, nodes[i].Name)
	}, port, w)
}

// LogBadRules logs what a control plane makes of each rule tailsuite refuses,
// for decision 0055's table. It fails nothing: they're refused either way. It
// takes two minutes at most, and logs what it has by then.
func LogBadRules(ctx context.Context, t *testing.T, ask Ask) {
	t.Helper()
	bad := BadRules()
	for i, answer := range badAnswers(ctx, ask, bad) {
		t.Logf("%s {%s}: %s", bad[i].Section, bad[i].Fields, answer)
	}
}

func badAnswers(ctx context.Context, ask Ask, bad []BadRule) []string {
	ctx, cancel := context.WithTimeout(ctx, badBound)
	defer cancel()
	answers := make([]string, len(bad))
	const workers = 4
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				// Its share, so that some that hang leave time for the rest.
				actx, cancel := share(ctx, (len(bad)-i+workers-1)/workers, badBound)
				rejected, err := ask(actx, bad[i].Policy())
				cancel()
				switch {
				case err != nil:
					answers[i] = "no answer: " + err.Error()
				case rejected != "":
					answers[i] = "rejected: " + strings.TrimSpace(rejected)
				default:
					answers[i] = "taken"
				}
			}
		})
	}
	for i := range bad {
		next <- i
	}
	close(next)
	wg.Wait()
	return answers
}

// each runs do on every probe at once, and waits for them all.
func each(ps []*probe, do func(*probe)) {
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Go(func() { do(p) })
	}
	wg.Wait()
}
