package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Filter is a node's compiled packet filter, as tailscaled holds it
// (`tailscale debug netmap`'s PacketFilterRules). Rules' CapGrant entries
// (application capabilities) aren't read: app grants are refused, so no
// result relies on them. The conformance check (#176) must read them.
type Filter struct {
	Rules []FilterRule `json:"rules"`
}

// FilterRule is one rule: traffic from SrcIPs to DstPorts is allowed.
type FilterRule struct {
	// SrcIPs are "*", an address, a prefix or a range ("a-b").
	SrcIPs []string `json:"srcIPs"`
	// DstPorts are where it may go.
	DstPorts []DstPort `json:"dstPorts"`
	// IPProto lists IP protocol numbers; empty means TCP, UDP and ICMP.
	IPProto []int `json:"ipProto,omitempty"`
}

// DstPort is a destination and its ports.
type DstPort struct {
	IP    string    `json:"ip"`
	Ports PortRange `json:"ports"`
}

// PortRange is an inclusive range of ports.
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// Netmap is what readiness needs from a node's network map.
type Netmap struct {
	// StableID is the node's own ID, by which other nodes choose it as their exit
	// node.
	StableID string
	// Self are the node's own tailnet addresses.
	Self []netip.Addr
	// Routes are the node's own routes. Tailscale lists those that are on.
	// headscale lists one only where the policy lets the node itself reach it, so
	// there they say nothing (0069). An exit node's own 0.0.0.0/0 is there exactly
	// while it's on, on headscale too (0071).
	Routes []netip.Prefix
	// SelfHomeDERP is the DERP region the node uses; zero until headscale
	// has learned it from the node, and often zero on Tailscale's control
	// plane even after the node has one.
	SelfHomeDERP int
	// SelfRelay is the home DERP region code Tailscale's magicsock
	// reports in `tailscale status --json` (`Self.Relay`); empty when the
	// engine didn't read status (headscale) or magicsock has none yet.
	SelfRelay string
	// Peers are the peers the node has.
	Peers []Peer
	// Filter is the node's compiled filter.
	Filter Filter
	// SSH is the node's compiled SSH policy.
	SSH SSHPolicy
}

// Peer is one peer in a node's network map.
type Peer struct {
	// Addrs are the peer's tailnet addresses.
	Addrs []netip.Addr
	// Online says whether control reports the peer connected.
	Online bool
	// HomeDERP is the DERP region the peer uses; zero until control has
	// learned it.
	HomeDERP int
	// Relay is the peer's DERP region code from `tailscale status --json`
	// (`Relay`); emptiness has the same meaning as SelfRelay's.
	Relay string
	// Routes are the ranges the node reaches through the peer, besides the
	// peer's own addresses.
	Routes []netip.Prefix
}

// routesPast are the ranges in a node's allowed addresses, besides its own.
func routesPast(own []netip.Addr, allowed []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range allowed {
		r, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, errors.New("reading the netmap: unreadable route")
		}
		if !r.IsSingleIP() || !slices.Contains(own, r.Addr()) {
			out = append(out, r)
		}
	}
	return out, nil
}

// ParseNetmap reads the JSON `tailscale debug netmap` prints.
func ParseNetmap(b []byte) (Netmap, error) {
	var raw struct {
		SelfNode struct {
			StableID   string
			Addresses  []string
			AllowedIPs []string
			HomeDERP   int
		}
		Peers []struct {
			Addresses  []string
			AllowedIPs []string
			Online     bool
			HomeDERP   int
		}
		PacketFilterRules []struct {
			SrcIPs   []string
			DstPorts []struct {
				IP    string
				Ports struct{ First, Last uint16 }
			}
			IPProto []int
		}
		// Read on its own: most nodes run no SSH server, and what theirs says
		// doesn't matter.
		SSHPolicy json.RawMessage
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Netmap{}, fmt.Errorf("reading the netmap: %w", err)
	}
	var nm Netmap
	var err error
	if nm.Self, err = prefixAddrs(raw.SelfNode.Addresses); err != nil {
		return Netmap{}, err
	}
	if nm.Routes, err = routesPast(nm.Self, raw.SelfNode.AllowedIPs); err != nil {
		return Netmap{}, err
	}
	nm.StableID, nm.SelfHomeDERP = raw.SelfNode.StableID, raw.SelfNode.HomeDERP
	for _, p := range raw.Peers {
		addrs, err := prefixAddrs(p.Addresses)
		if err != nil {
			return Netmap{}, err
		}
		routes, err := routesPast(addrs, p.AllowedIPs)
		if err != nil {
			return Netmap{}, err
		}
		nm.Peers = append(nm.Peers, Peer{Addrs: addrs, Online: p.Online, HomeDERP: p.HomeDERP, Routes: routes})
	}
	nm.Filter.Rules = []FilterRule{}
	for _, r := range raw.PacketFilterRules {
		fr := FilterRule{SrcIPs: r.SrcIPs, IPProto: r.IPProto}
		for _, d := range r.DstPorts {
			fr.DstPorts = append(fr.DstPorts, DstPort{IP: d.IP, Ports: PortRange{First: d.Ports.First, Last: d.Ports.Last}})
		}
		nm.Filter.Rules = append(nm.Filter.Rules, fr)
	}
	nm.SSH = parseSSHPolicy(raw.SSHPolicy)
	return nm, nil
}

// prefixAddrs reads a node's addresses, which a netmap writes as
// single-address prefixes ("100.64.0.1/32").
func prefixAddrs(ss []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, errors.New("reading the netmap: unreadable tailnet address")
		}
		out = append(out, p.Addr())
	}
	return out, nil
}

// SrcAdmits says whether a rule's sources include addr. A source it can't
// read admits everything. The readiness wait then expects more peers,
// never fewer: a peer it wrongly expects stops the run at the wait's
// bound (exit 3), while one it wrongly left out could let a probe start
// before the path exists, and time out like a deny.
func (r FilterRule) SrcAdmits(addr netip.Addr) bool {
	return slices.ContainsFunc(r.SrcIPs, func(s string) bool {
		match, readable := matchAddr(s, addr)
		return match || !readable
	})
}

// SrcUnreadable says whether any of the rule's sources is one SrcAdmits
// can't read, such as a node capability ("cap:…").
func (r FilterRule) SrcUnreadable() bool {
	return slices.ContainsFunc(r.SrcIPs, func(s string) bool {
		_, readable := matchAddr(s, netip.Addr{})
		return !readable
	})
}

// HasPort says whether the rule allows TCP to port on any destination. A
// rule for UDP alone doesn't: see HasUDPPort.
func (r FilterRule) HasPort(port uint16) bool { return r.hasPort(6, port) }

// HasUDPPort says whether the rule allows UDP to port on any destination.
func (r FilterRule) HasUDPPort(port uint16) bool { return r.hasPort(17, port) }

func (r FilterRule) hasPort(ipProto int, port uint16) bool {
	if len(r.IPProto) > 0 && !slices.Contains(r.IPProto, ipProto) {
		return false
	}
	return slices.ContainsFunc(r.DstPorts, func(d DstPort) bool { return d.Ports.First <= port && port <= d.Ports.Last })
}

// Admits says whether a filter may let a protocol, by its IP number, from source
// through to one port of one address. It's about that address and no other, as
// HasPort isn't: on a subnet router, a rule for the router itself says nothing
// of the machines behind it. Like SrcAdmits, it takes what it can't read for a
// yes, so only its no is certain. Protocol 0 is any, on any port.
func (f Filter) Admits(source netip.Addr, ipProto int, port uint16, dest netip.Addr) bool {
	return slices.ContainsFunc(f.Rules, func(r FilterRule) bool {
		if ipProto != 0 && len(r.IPProto) > 0 && !slices.Contains(r.IPProto, ipProto) {
			return false
		}
		return r.SrcAdmits(source) && slices.ContainsFunc(r.DstPorts, func(d DstPort) bool {
			match, readable := matchAddr(d.IP, dest)
			return (match || !readable) && (ipProto == 0 || d.Ports.First <= port && port <= d.Ports.Last)
		})
	})
}

// matchAddr says whether a filter's address, prefix or range includes addr,
// and whether it could be read at all.
func matchAddr(s string, addr netip.Addr) (match, readable bool) {
	if s == "*" {
		return true, true
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil {
			return false, false
		}
		return a.Compare(addr) <= 0 && addr.Compare(b) <= 0, true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Contains(addr), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a == addr, true
	}
	return false, false
}
