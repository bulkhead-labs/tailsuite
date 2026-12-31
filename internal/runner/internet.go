package runner

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Paths to the internet, behind an exit node (0071). What's there is the lab's
// stand-in, a machine like one on a LAN: lan.go has the questions after a blocked
// probe, and this file has what only the internet needs.

// theStandIn is what a reason calls it.
const theStandIn = "the lab's stand-in for the internet"

// isStandIn says whether a name is the lab's stand-in in this run. The name alone
// doesn't: with no exit node in the project, a device or a machine on a LAN may be
// called internet, and is like any other.
func (r *runner) isStandIn(name string) bool { return r.exits != nil && name == model.Internet }

// probesInternet says whether the run will send a probe to the internet for a pair.
func probesInternet(pt suite.Planned, pp suite.PlannedPair) bool {
	return pp.Through != nil && pp.Through.Internet && pt.Skipped == "" && pt.Unknown == "" && pt.SSH == "" && pt.Expect != suite.Check &&
		len(pp.Needs.Refused) == 0 && pp.NoRoute == ""
}

// addInternet takes the lab's stand-in into the run, before anything is sent. The
// runner sends to no other address for the internet, so one that isn't reserved for
// documentation is an error, and so is a test whose way there isn't the lab's. A
// project with no exit node has no stand-in, whatever its lab says.
func (r *runner) addInternet(planned []suite.Planned) error {
	var in engine.LANNode
	lab, has := r.cfg.Lab.(engine.InternetLab)
	if has = has && len(r.cfg.Project.Lab.ExitNodes()) > 0; has {
		in, has = lab.Internet()
	}
	if has {
		if err := standInFits(in); err != nil {
			return fmt.Errorf("runner: %w, so nothing was sent", err)
		}
		_, isNode := r.nodes[model.Internet]
		if _, isMachine := r.machines[model.Internet]; isNode || isMachine {
			return fmt.Errorf("runner: the lab has %s and something else called %s", theStandIn, model.Internet)
		}
		if _, ok := r.nodes[in.Router]; !ok {
			return fmt.Errorf("runner: the lab has no node %s, the exit node in front of %s", in.Router, theStandIn)
		}
		in.Name = model.Internet
		r.exits, r.machines[in.Name] = lab, in
	}
	for _, pt := range planned {
		for _, pp := range pt.Pairs {
			switch {
			case !probesInternet(pt, pp):
				continue
			case !has:
				return fmt.Errorf("runner: test %q is about the internet, and the lab has no stand-in for it", pt.Name)
			case pp.Through.Router != in.Router:
				return fmt.Errorf("runner: test %q goes to the internet by %s, and the lab's exit node is %s", pt.Name, pp.Through.Router, in.Router)
			case pp.From == in.Router:
				// It would get there on its own network, whatever the policy says.
				return fmt.Errorf("runner: test %q is from the exit node %s, which reaches the internet without the tailnet", pt.Name, pp.From)
			}
			for _, proto := range pt.Protocols {
				if probe := pp.ProbeFor(proto); probe != "" && probe != agent.ProtoICMP {
					r.listenOnInternet(agent.Listener{Proto: probe, Port: pt.Port})
				}
			}
		}
	}
	return nil
}

// listenOnInternet adds a listener that a test asks for. TCP and HTTP share a port,
// and an HTTP request goes over TCP, so HTTP stands for both: see overHTTP.
func (r *runner) listenOnInternet(l agent.Listener) {
	i := slices.IndexFunc(r.standIn, func(o agent.Listener) bool {
		return o.Port == l.Port && (o.Proto == agent.ProtoUDP) == (l.Proto == agent.ProtoUDP)
	})
	switch {
	case i < 0:
		r.standIn = append(r.standIn, l)
	case l.Proto == agent.ProtoHTTP:
		r.standIn[i] = l
	}
}

// overHTTP says whether a TCP probe to the internet has to be an HTTP request, since
// another test has the stand-in serve HTTP on that port.
func (r *runner) overHTTP(pp suite.PlannedPair, port int) bool {
	return pp.Through != nil && pp.Through.Internet && pp.Probe == agent.ProtoTCP && slices.Contains(r.standIn, agent.Listener{Proto: agent.ProtoHTTP, Port: port})
}

// standInFits says what's wrong with where the lab has its stand-in.
func standInFits(in engine.LANNode) error {
	reserved := func(a netip.Addr) bool {
		return slices.ContainsFunc(engine.StandInRanges(), func(p netip.Prefix) bool { return p.Contains(a) })
	}
	inside := slices.ContainsFunc(engine.StandInRanges(), func(p netip.Prefix) bool { return in.Range.Bits() >= p.Bits() && p.Contains(in.Range.Addr()) })
	switch {
	case !reserved(in.IPv4) || !inside:
		return fmt.Errorf("%s is at %s on %s, which isn't in a range reserved for documentation (%v)", theStandIn, in.IPv4, in.Range, engine.StandInRanges())
	case !in.Range.Contains(in.IPv4) || !in.Range.Contains(in.RouterIP) || in.IPv4 == in.RouterIP:
		return fmt.Errorf("%s is at %s and its exit node at %s, which aren't two addresses on %s", theStandIn, in.IPv4, in.RouterIP, in.Range)
	}
	return nil
}

// checkInternet asks the stand-in itself whether it has the address that the probes
// go to. It's asked through the sandbox, before the first probe.
func (r *runner) checkInternet(ctx context.Context) error {
	if r.exits == nil {
		return nil
	}
	holds, err := r.holdsItsAddress(ctx, model.Internet)
	switch {
	case err != nil:
		return fmt.Errorf("runner: asking %s for its address: %w", theStandIn, err)
	case !holds:
		return fmt.Errorf("runner: %s doesn't have the address %s, so nothing was sent", theStandIn, r.machines[model.Internet].IPv4)
	}
	return nil
}

// exitDown says what shows that the exit node isn't one now or, unless from is "",
// that this device doesn't use it, or "". f is the exit node's filter. It takes both
// signs: the stand-in's marker there ties the answer to this policy, and says less of
// the route than the exit node's own map does.
func (r *runner) exitDown(ctx context.Context, in engine.LANNode, f engine.Filter, from string) string {
	if !r.cfg.Lab.Serves(f, in) {
		return in.Router + "'s filter doesn't show that it serves the internet in the lab"
	}
	if err := r.ask(ctx, tailscaledOf(in.Router), filterWait, r.exits.ExitRouteOn); err != nil {
		return fmt.Sprintf("the check that %s is on as an exit node failed (%v)", in.Router, err)
	}
	if from == "" {
		return ""
	}
	if err := r.ask(ctx, tailscaledOf(from), filterWait, func(ctx context.Context) error { return r.exits.UsesExit(ctx, r.nodes[from]) }); err != nil {
		return fmt.Sprintf("the check that %s uses the exit node %s failed (%v)", from, in.Router, err)
	}
	return ""
}

// recheckInternet asks once more, after the last test's probe, whether the exit node
// is on and its guard holds. When either isn't so, no path to the internet is proven,
// open or closed.
func (r *runner) recheckInternet(ctx context.Context, results []TestResult) {
	proven := func(p PairResult) bool {
		return p.Through != nil && p.Through.Internet && (p.Result == Pass || p.Result == Fail)
	}
	if !slices.ContainsFunc(results, func(t TestResult) bool { return slices.ContainsFunc(t.Pairs, proven) }) {
		return
	}
	in, why := r.machines[model.Internet], ""
	if f, err := r.filterNow(ctx, in.Router); err != nil {
		why = in.Router + "'s packet filter couldn't be read"
	} else {
		why = r.routeDown(ctx, in, f, "")
	}
	if why == "" {
		return
	}
	for ti := range results {
		for pi := range results[ti].Pairs {
			p := &results[ti].Pairs[pi]
			if !proven(*p) {
				continue
			}
			for i := range p.Halves {
				if h := &p.Halves[i]; h.Saw != sawUnknown {
					h.Reason, h.Cause = fmt.Sprintf("%s, but after the tests %s, so that may not be the policy's doing", h.Saw, why), causeRouteDown
					h.Saw = sawUnknown
				}
			}
			p.Result, p.Reason, p.Cause = judge(results[ti].Expect, p.Halves)
		}
	}
}
