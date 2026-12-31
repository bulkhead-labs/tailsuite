package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// When a lab with LANs is ready, and what shows that a router serves a machine
// (0069). A route that isn't on looks just like a policy that says no: the
// router's filter has nothing for anyone. So each machine has a marker of its
// own, which reaches that filter only with a route that holds its address.

// machineMarkerNote labels a machine's marker in the patch the user is shown.
const machineMarkerNote = "tailsuite's readiness marker for a machine behind a router: from an address no node holds, so it allows nothing"

// Served is a machine that the tailnet has a way to: its router is the only
// device with a route to it that's on, and Route is the narrowest of them. The
// stand-in for the internet is one too, by its exit node's 0.0.0.0/0.
type Served struct {
	LANNode
	Route netip.Prefix
}

// Served are those of the machines that the plan's routes lead to. One that no
// route or another device's leads to isn't among them, and nothing about a path
// to it can be proven.
func (p LabPlan) Served(machines []LANNode) []Served {
	t := model.Tailnet{}
	for _, d := range p.Devices {
		t.Devices = append(t.Devices, model.Device{Name: d.Name, Routes: d.Routes})
	}
	var out []Served
	for _, m := range machines {
		on := t.RoutesTo(m.IPv4, false)
		if len(on) > 0 && !slices.ContainsFunc(on, func(r model.RouteTo) bool { return r.Device != m.Router }) {
			out = append(out, Served{LANNode: m, Route: on[0].Route})
		}
	}
	return out
}

// HasRoutes says whether any device advertises an IPv4 route. Without one, the
// lab is the same as if there were no such thing as a route.
func (p LabPlan) HasRoutes() bool {
	return slices.ContainsFunc(p.Devices, func(d PlanDevice) bool { return len(IPv4Routes(d.Routes.Advertised)) > 0 })
}

// IPv4Routes are those of the routes that a lab builds.
func IPv4Routes(routes []netip.Prefix) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(routes), func(p netip.Prefix) bool { return !p.Addr().Is4() })
}

// JoinRoutes writes routes as Tailscale's client and headscale take them.
func JoinRoutes(routes []netip.Prefix) string {
	var out []string
	for _, r := range routes {
		out = append(out, r.String())
	}
	return strings.Join(out, ",")
}

// LANNodes finds the running machines of the plan's LANs among a lab's nodes. A
// machine that isn't there, or one that the plan doesn't have, is an error. The
// stand-in for the internet isn't among them: see StandInNode.
func LANNodes(plan []LAN, nodes []sandbox.Node) ([]LANNode, error) {
	var out []LANNode
	hasStandIn := false
	for _, l := range plan {
		if l.internet {
			hasStandIn = true
			continue
		}
		for _, m := range l.Machines {
			i := slices.IndexFunc(nodes, func(n sandbox.Node) bool { return n.Name == m.Name && n.Role == sandbox.RoleMachine })
			if i < 0 {
				return nil, fmt.Errorf("the lab has no machine %s on the LAN %s", m.Name, l.Name)
			}
			out = append(out, LANNode{Name: m.Name, IPv4: m.IP, LAN: l.Name, Range: l.Range, Router: l.Router, RouterIP: l.RouterIP, Sandbox: nodes[i]})
		}
	}
	for _, n := range nodes {
		if hasStandIn && n.Name == model.Internet {
			continue
		}
		if n.Role == sandbox.RoleMachine && !slices.ContainsFunc(out, func(m LANNode) bool { return m.Name == n.Name }) {
			return nil, fmt.Errorf("the lab has a machine %s the plan doesn't", n.Name)
		}
	}
	return out, nil
}

// WithMachineMarkers adds a marker for each machine to a policy that WithMarker
// has been through, and returns the new policy and the operations it took. Its
// port is another than that marker's, whose destination is everything.
func WithMachineMarkers(src []byte, port uint16, machines []Served) ([]byte, []PatchOp, error) {
	if len(machines) == 0 {
		return src, nil, nil
	}
	f, err := policy.Parse(src)
	if err != nil {
		return nil, nil, err
	}
	grants, ok := f.FilePointer("/grants")
	if !ok {
		return nil, nil, errors.New("the policy has no marker yet")
	}
	var ops []PatchOp
	for _, m := range machines {
		note := machineMarkerNote
		if m.Route == model.ExitRoute {
			note = standInMarkerNote
		}
		op, err := grantOf(grants, MarkerSource, m.IPv4.String(), port, note)
		if err != nil {
			return nil, nil, err
		}
		ops = append(ops, op)
	}
	out, err := ApplyPatch(src, ops)
	return out, ops, err
}

// grantOf adds one grant to the policy's list of them.
func grantOf(grants, src, dst string, port uint16, note string) (PatchOp, error) {
	b, err := json.Marshal(map[string][]string{"src": {src}, "dst": {dst}, "ip": {fmt.Sprintf("tcp:%d", port)}})
	return PatchOp{Op: "add", Path: grants + "/-", Value: b, Note: note}, err
}

// HasMachineMarker says whether a filter holds the marker on port for exactly
// this address. A rule for a wider range that has the address in it isn't one.
func (f Filter) HasMachineMarker(port uint16, addr netip.Addr) bool {
	return slices.ContainsFunc(f.Rules, func(r FilterRule) bool {
		return isMarker(r) && r.HasPort(port) && slices.ContainsFunc(r.DstPorts, func(d DstPort) bool {
			return d.Ports == PortRange{First: port, Last: port} && (d.IP == addr.String() || d.IP == netip.PrefixFrom(addr, addr.BitLen()).String())
		})
	})
}

// WaitRoutes is WaitReady for a lab with LANs. In the same bound it also waits
// until:
//
//   - each router shows that it serves each of its machines: lacks says what the
//     router's network map doesn't show yet, as "its filter doesn't …", or nothing;
//   - each device that this filter lets in to a machine has the router's route to
//     it in its network map, and its kernel sends the machine's address through
//     the tunnel. A network map alone isn't proof of a route.
//
// unsent says which of the addresses a node's kernel wouldn't send through the
// tunnel, or that there's none: see Unsent.
func WaitRoutes(ctx context.Context, nodes []Node, read func(ctx context.Context, i int) (Netmap, error), port uint16, lacks func(router Netmap, s Served) string, w Wait, served []Served,
	unsent func(ctx context.Context, n Node, to []netip.Addr) (netip.Addr, error)) error {
	return waitReady(ctx, nodes, read, port, w, served, func(ctx context.Context, nm []Netmap) (string, string, error) {
		return missingRoute(ctx, nodes, nm, lacks, served, unsent)
	})
}

func missingRoute(ctx context.Context, nodes []Node, nm []Netmap, serves func(Netmap, Served) string, served []Served, unsent func(context.Context, Node, []netip.Addr) (netip.Addr, error)) (node, lacks string, err error) {
	routers := make([]int, len(served))
	for k, s := range served {
		routers[k] = slices.IndexFunc(nodes, func(n Node) bool { return n.Name == s.Router })
		if routers[k] < 0 {
			return s.Router, "it isn't in the lab", nil
		}
		if why := serves(nm[routers[k]], s); why != "" {
			return s.Router, why + " yet", nil
		}
	}
	for i, n := range nodes {
		by := map[netip.Addr]string{}
		var to []netip.Addr
		for k, s := range served {
			r := nm[routers[k]]
			if i == routers[k] || !slices.ContainsFunc(nm[i].Self, func(a netip.Addr) bool { return s.letsIn(r.Filter, a) }) {
				continue
			}
			if peer, _ := findPeer(nm[i], r.Self); !slices.Contains(peer.Routes, s.Route) {
				return n.Name, fmt.Sprintf("it doesn't have %s's route to %s yet", s.Router, s.Route), nil
			}
			to, by[s.IPv4] = append(to, s.IPv4), s.Router
		}
		if len(to) == 0 {
			continue
		}
		switch left, err := unsent(ctx, n, to); {
		case err != nil:
			return n.Name, "", err
		case left.IsValid():
			return n.Name, fmt.Sprintf("it doesn't send %s to %s yet", left, by[left]), nil
		}
	}
	return "", "", nil
}

// Unsent asks a node's kernel, in one command that sends nothing, for the first
// of the addresses that it wouldn't send through the tunnel. It returns the zero
// address when there's none.
func Unsent(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, to []netip.Addr) (netip.Addr, error) {
	var batch strings.Builder
	for _, a := range to {
		fmt.Fprintf(&batch, "route get %s\n", a)
	}
	out, err := ip(ctx, sb, node, batch.String(), "-batch", "-")
	var failed *ipError
	if err != nil && (!errors.As(err, &failed) || !failed.rejected()) {
		return netip.Addr{}, fmt.Errorf("asking its kernel for its routes: %w", err)
	}
	sent := map[string]bool{}
	for line := range strings.Lines(out) {
		// 10.20.0.15 dev tailscale0 table 52 src 100.64.0.1 …
		if f := strings.Fields(line); len(f) > 2 && slices.Contains(f, TailnetInterface) && f[slices.Index(f, TailnetInterface)-1] == "dev" {
			sent[f[0]] = true
		}
	}
	for _, a := range to {
		if !sent[a.String()] {
			return a, nil
		}
	}
	return netip.Addr{}, nil
}
