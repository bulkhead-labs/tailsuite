package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// How a lab on this engine starts: each device has a way out to the internet, and so
// the guard, and the lab has a name server of its own (0070).

const (
	// labNetwork is the lab's own network, whose way out leads to Tailscale.
	labNetwork = "tailnet"
	// ResolverName is the container that looks up names for the devices. No
	// device or machine may have it.
	ResolverName = "tailsuite-resolver"
)

// startResolver starts the lab's own name server, on its own network. A device's
// lookups leave from inside it, where the guard rejects those to a name server in a
// LAN's range or among Tailscale's own addresses. This container has no guard, and
// nothing leads to it from the tailnet.
func startResolver(ctx context.Context, sb sandbox.Sandbox, net sandbox.Network, agentBinary []byte) (netip.Addr, error) {
	n, err := sb.StartNode(ctx, sandbox.NodeSpec{
		Name:       ResolverName,
		Role:       sandbox.RoleService,
		Image:      TailscaleImage,
		Networks:   []sandbox.Network{net},
		Entrypoint: []string{control.AgentPath, "resolve"},
		Files:      []sandbox.File{control.AgentFile(agentBinary)},
	})
	if err != nil {
		return netip.Addr{}, fmt.Errorf("starting the lab's name server: %w", err)
	}
	if at := n.Addrs[net.Name]; at.IsValid() {
		return at, nil
	}
	return netip.Addr{}, errors.New("the lab's name server has no address")
}

// startNodes starts the LANs, the lab's own network and its name server, then each
// device, with the guard. None of them has joined yet.
func (l *Lab) startNodes(ctx context.Context, plan engine.LabPlan, agentBinary []byte) error {
	// Before the lab's own network, which makes room for them (0068).
	started, err := engine.StartLANs(ctx, l.sb, l.lans, TailscaleImage, agentBinary)
	if err != nil {
		return err
	}
	if err := l.withLANs(plan, l.lans, started.Machines()); err != nil {
		return err
	}
	net, err := l.sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: labNetwork, Internet: true})
	if err != nil {
		return err
	}
	resolver, err := startResolver(ctx, l.sb, net, agentBinary)
	if err != nil {
		return err
	}
	l.nodes = make([]engine.Node, len(plan.Devices))
	for i, d := range plan.Devices {
		n, err := l.sb.StartNode(ctx, started.Join(sandbox.NodeSpec{
			Name:       d.Name,
			Image:      TailscaleImage,
			Networks:   []sandbox.Network{net},
			Entrypoint: tailscaledEntrypoint(d),
			Files:      []sandbox.File{control.AgentFile(agentBinary)},
			Resolver:   resolver,
		}))
		if err != nil {
			return fmt.Errorf("starting node %s: %w", d.Name, err)
		}
		// Every device has a way out, so each gets the guard, and before any joins.
		if err := engine.Guard(ctx, l.sb, n, l.lans); err != nil {
			return err
		}
		l.nodes[i] = engine.Node{Name: d.Name, Sandbox: n, SSH: d.SSH}
	}
	return nil
}
