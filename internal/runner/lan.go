package runner

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Paths to a machine behind a subnet router (0069). The machine has no Tailscale
// and no filter: the filter of its router decides, and the router has to be there
// to have one, serve the route and forward. Any of those missing blocks a probe
// just as the policy does.

// causeRouteDown is why a blocked half is unknown when the router wasn't seen to carry
// traffic to the machine, whatever the policy says.
const causeRouteDown = "route-down"

// blockOnLAN is block for a machine behind a router. The questions go from what
// would make every later answer meaningless to what's about this one path. It
// reads the filter and asks the kernel again after each blocked probe, so neither
// answer is from before a router broke.
func (r *runner) blockOnLAN(ctx context.Context, pp suite.PlannedPair, m engine.LANNode, port int, h *HalfResult) {
	what := m.Name
	if m.Name == model.Internet {
		what = theStandIn
	}
	switch {
	case h.Outcome.NoRoute && m.Name == model.Internet:
		h.Reason = fmt.Sprintf("no route: %s holds no route through the exit node %s", pp.From, m.Router)
	case h.Outcome.NoRoute:
		h.Reason = fmt.Sprintf("no route: %s holds no route to the LAN %s", pp.From, m.LAN)
	}
	unknown := func(cause, why string) {
		h.Saw, h.Reason, h.Cause = sawUnknown, "blocked, but "+why+", so the block may not be the policy's", cause
	}
	f, err := r.filterNow(ctx, m.Router)
	if err != nil {
		unknown("filter-unreadable", m.Router+"'s packet filter couldn't be read: the router may be down")
		return
	}
	if why := r.routeDown(ctx, m, f, pp.From); why != "" {
		unknown(causeRouteDown, why)
		return
	}
	if h.Control = r.controlOnLAN(ctx, pp, m, f, port, h.Protocol, h.Probe); !h.Control.Alive {
		h.controlDead(what)
		return
	}
	if cause, why := labsFault(f, nil, h.Protocol, uint16(port), r.nodes[pp.From].IPv4, m.IPv4); why != "" { //nolint:gosec // G115: checked when the suite loaded
		unknown(cause, strings.Replace(why, "the target's", m.Router+"'s", 1))
	}
}

// routeDown says what shows that a router doesn't carry traffic to a machine now, or
// "". f is its filter, just read. For the internet it also asks whether from uses the
// exit node: see exitDown.
func (r *runner) routeDown(ctx context.Context, m engine.LANNode, f engine.Filter, from string) string {
	to := "its LANs"
	if m.Name == model.Internet {
		if why := r.exitDown(ctx, m, f, from); why != "" {
			return why
		}
		to = theStandIn + ", its LANs"
	} else if !r.cfg.Lab.Serves(f, m) {
		return fmt.Sprintf("%s isn't serving %s in the lab", m.Router, m.Range)
	}
	if err := r.ask(ctx, m.Router+"'s kernel", filterWait, func(ctx context.Context) error { return r.cfg.Lab.Forwards(ctx, m) }); err != nil {
		return fmt.Sprintf("the check that %s forwards to %s and nowhere else failed (%v)", m.Router, to, err)
	}
	return ""
}

// filterNow is filter without what an earlier probe read.
func (r *runner) filterNow(ctx context.Context, name string) (f engine.Filter, err error) {
	for range filterTries {
		if err = r.ask(ctx, tailscaledOf(name), filterWait, func(ctx context.Context) error {
			var err error
			f, err = r.cfg.Lab.CompiledFilter(ctx, r.nodes[name])
			return err
		}); err == nil {
			break
		}
	}
	return f, err
}

// controlOnLAN proves a machine is alive on the port: from a device that f, its
// router's filter, admits, other than the test's source, and so through the
// router. The router itself is never that device, since it reaches its LAN without
// the tailnet. Only when the policy lets no device in is it the router, from its
// own side of the LAN. A device that's let in and gets no answer is no reason to
// fall back on that: the way there may be what's broken. For the internet, no exit
// node is such a device, on or off: it can't use another one.
func (r *runner) controlOnLAN(ctx context.Context, pp suite.PlannedPair, m engine.LANNode, f engine.Filter, port int, proto, probe string) *Control {
	key := fmt.Sprintf("%s:%d:%s", m.Name, port, probe)
	defer r.turn("control " + key)()
	r.mu.Lock()
	c, ok := r.controls[key]
	r.mu.Unlock()
	if ok && c.From != pp.From {
		return c
	}
	addrs := map[string]netip.Addr{}
	for name, n := range r.nodes {
		if name != m.Router && (m.Name != model.Internet || !r.cfg.Project.Lab.Devices[name].ExitNode) {
			addrs[name] = n.IPv4
		}
	}
	allowed := filterAdmits(f, proto, uint16(port), addrs, m.IPv4) //nolint:gosec // G115: a port, checked when the suite loaded
	others := slices.DeleteFunc(slices.Clone(allowed), func(from string) bool { return from == pp.From })
	c = &Control{}
	if !slices.ContainsFunc(others, func(from string) bool { return r.tryControl(ctx, c, from, m.Name, port, probe) }) && len(others) == 0 {
		c.OnLAN = true
		r.tryControl(ctx, c, m.Router, m.Name, port, probe)
	}
	// With the test's source the only one let in, this control is for its own path
	// alone: for another's, that source is the one to try.
	if len(allowed) == len(others) {
		r.mu.Lock()
		r.controls[key] = c
		r.mu.Unlock()
	}
	return c
}
