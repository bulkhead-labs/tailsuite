package tailscale

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// statusJSON is the part of `tailscale status --json` readiness needs
// when the netmap's HomeDERP fields are zero. On Tailscale's cloud
// control plane a node's own SelfNode.HomeDERP can stay zero: magicsock
// keeps the home DERP it selected (`c.myDerp`) itself, and status
// exposes it as the Relay region code.
type statusJSON struct {
	Self struct {
		Relay  string
		Online bool
	}
	Peer map[string]struct {
		TailscaleIPs []string
		Relay        string
		Online       bool
	}
}

// applyStatus copies the relay regions and online state from
// `tailscale status --json` into nm, matching peers by tailnet address.
// Online is only ever turned on, so a peer the netmap reports offline
// stays offline until status also reports it connected.
func applyStatus(nm *engine.Netmap, b []byte) error {
	var raw statusJSON
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("reading the status: %w", err)
	}
	nm.SelfRelay = raw.Self.Relay
	for _, sp := range raw.Peer {
		addrs, err := statusAddrs(sp.TailscaleIPs)
		if err != nil {
			return err
		}
		for i := range nm.Peers {
			if !slices.ContainsFunc(nm.Peers[i].Addrs, func(a netip.Addr) bool { return slices.Contains(addrs, a) }) {
				continue
			}
			if sp.Relay != "" {
				nm.Peers[i].Relay = sp.Relay
			}
			if sp.Online {
				nm.Peers[i].Online = true
			}
		}
	}
	return nil
}

// statusAddrs reads a peer's tailnet addresses from status, which writes
// them without prefixes ("100.64.0.1"). The address isn't included in
// errors: readiness diagnostics stay free of addresses.
func statusAddrs(ss []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, errors.New("reading the status: unreadable tailnet address")
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}
