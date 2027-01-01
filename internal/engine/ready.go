package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/tailscale/hujson"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// MarkerSource is the readiness marker's source: an address in TEST-NET-1
// (RFC 5737), outside the tailnet's range, which no node holds or can be
// given, on either engine. Both engines keep a rule from it as a rule of
// its own, beside an allow-all rule too (0021 for Tailscale; #5's
// integration test for headscale, which also tried a source inside the
// range).
const MarkerSource = "192.0.2.77/32"

// Marker ports are chosen in this range, one per apply.
const (
	markerPortMin = 41000
	markerPortMax = 61000
)

// allowAll is a new tailnet's default, made explicit: exact for a policy
// with neither an acls nor a grants section (0016).
const allowAll = `{"src": ["*"], "dst": ["*"], "ip": ["*"]}`

// MarkerNote labels the marker in the patch the user is shown.
const MarkerNote = "tailsuite's readiness marker: from an address no node holds, so it allows nothing"

// WithMarker adds the readiness marker for port to an engine's copy of the
// policy, and returns the new copy and the operations it took. The marker
// isn't part of Lower's patch, so Lower stays pure (0016).
//
// A policy with neither an acls nor a grants section gets its default made
// explicit first: both engines allow everything for it, and with the
// marker alone would allow only the marker. An empty section, such as
// "grants": [], denies everything on both engines, and gets no default
// (0021).
func WithMarker(src []byte, port uint16) ([]byte, []PatchOp, error) {
	f, err := policy.Parse(src)
	if err != nil {
		return nil, nil, err
	}
	marker, err := json.Marshal(map[string][]string{
		"src": {MarkerSource},
		"dst": {"*"},
		"ip":  {fmt.Sprintf("tcp:%d", port)},
	})
	if err != nil {
		return nil, nil, err
	}
	_, hasACLs := f.FilePointer("/acls")
	grants, hasGrants := f.FilePointer("/grants")
	// A section counts only as a list: null is read differently by
	// different engines, and Lower refuses it.
	if (hasACLs && f.Policy.ACLs == nil) || (hasGrants && f.Policy.Grants == nil) {
		return nil, nil, errors.New("the policy has an acls or grants section that isn't a list")
	}
	var ops []PatchOp
	switch {
	case hasGrants:
		ops = append(ops, PatchOp{Op: "add", Path: grants + "/-", Value: marker, Note: MarkerNote})
	case hasACLs:
		ops = append(ops, PatchOp{Op: "add", Path: "/grants", Value: json.RawMessage("[" + string(marker) + "]"), Note: MarkerNote})
	default:
		ops = append(ops,
			PatchOp{Op: "add", Path: "/grants", Value: json.RawMessage("[" + allowAll + "]"),
				Note: "the policy has neither acls nor grants, so it allows everything: that default, made explicit"},
			PatchOp{Op: "add", Path: "/grants/-", Value: marker, Note: MarkerNote})
	}
	out, err := ApplyPatch(src, ops)
	if err != nil {
		return nil, nil, err
	}
	return out, ops, nil
}

// ApplyPatch applies RFC 6902 operations to a HuJSON file with
// tailscale/hujson, which keeps comments and formatting elsewhere.
func ApplyPatch(src []byte, ops []PatchOp) ([]byte, error) {
	if len(ops) == 0 {
		return slices.Clone(src), nil
	}
	v, err := hujson.Parse(src)
	if err != nil {
		return nil, fmt.Errorf("patching the policy: %w", err)
	}
	b, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	if err := v.Patch(b); err != nil {
		return nil, fmt.Errorf("patching the policy: %w", err)
	}
	return v.Pack(), nil
}

// NewMarkerPort picks a port for the next apply's markers that no node has one
// for now, in its filter or its SSH policy, and that isn't taken. So a wait can't
// be satisfied by an earlier apply's, even one made by another tailsuite process.
func NewMarkerPort(current []Netmap, taken ...uint16) (uint16, error) {
	used := map[uint16]bool{}
	for _, p := range taken {
		used[p] = true
	}
	for _, nm := range current {
		for _, p := range nm.SSH.markerPorts() {
			used[p] = true
		}
		for _, r := range nm.Filter.Rules {
			if isMarker(r) {
				for _, d := range r.DstPorts {
					for p := int(d.Ports.First); p <= int(d.Ports.Last); p++ {
						used[uint16(p)] = true //nolint:gosec // G115: bounded by Last, a uint16
					}
				}
			}
		}
	}
	var free []uint16
	for p := markerPortMin; p < markerPortMax; p++ {
		if !used[uint16(p)] {
			free = append(free, uint16(p))
		}
	}
	if len(free) == 0 {
		return 0, fmt.Errorf("no port left for the readiness marker: every port from %d to %d holds one", markerPortMin, markerPortMax-1)
	}
	return free[rand.IntN(len(free))], nil //nolint:gosec // G404: a port, not a secret
}

func isMarker(r FilterRule) bool {
	src := netip.MustParsePrefix(MarkerSource)
	return len(r.SrcIPs) == 1 && (r.SrcIPs[0] == src.Addr().String() || r.SrcIPs[0] == src.String())
}

// IsMarkerSource says whether a rule's source is exactly the marker's address,
// bare or /32, or a host for it: a wait couldn't tell that rule from the
// marker. An engine may read a name without the spaces around it, as headscale
// 0.29.6 does, and the docs also write a host as host:name. So both the source
// and the names in hosts are compared without either, and without case.
func IsMarkerSource(source string, hosts map[string]string) bool {
	is := func(address string) bool {
		address = strings.TrimSpace(address)
		return address == MarkerSource || address == strings.TrimSuffix(MarkerSource, "/32")
	}
	plain := func(name string) string {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "host:"))
	}
	for name, address := range hosts {
		if strings.EqualFold(plain(name), plain(source)) && is(address) {
			return true
		}
	}
	return is(source)
}

// HasMarker says whether a filter holds the marker for port.
func (f Filter) HasMarker(port uint16) bool {
	return slices.ContainsFunc(f.Rules, func(r FilterRule) bool { return isMarker(r) && r.HasPort(port) })
}

// Lacks says why a node's netmap doesn't show the apply whose marker is on port,
// or "" when it does: its filter has to hold the marker and, on a node that runs
// an SSH server, its SSH policy the marker's twin.
func (m Netmap) Lacks(n Node, port uint16) string {
	switch {
	case !m.Filter.HasMarker(port):
		return fmt.Sprintf("its filter doesn't hold the marker on port %d yet", port)
	case n.SSH && m.SSH.Unreadable != nil:
		return m.SSH.Unreadable.Error()
	case n.SSH && !m.SSH.HasMarker(port):
		return "its SSH policy doesn't hold the marker yet"
	}
	return ""
}

// Wait is how long to wait for a lab to be ready, and how often to look.
type Wait struct {
	Bound time.Duration
	Poll  time.Duration
}

// WaitReady waits, bounded, until every node shows the apply whose
// marker is on port (0016):
//
//   - its compiled filter holds the marker;
//   - its compiled SSH policy does too, if it runs an SSH server. No other node
//     reads its own, and nobody says that Tailscale sends it one;
//   - its network map or status knows the node's DERP region;
//   - its peers include every node it should have: those its filter
//     admits traffic from, and those whose filters admit traffic from it. An exit
//     node's filter has everybody's rules, so only those for itself and for what's
//     behind it count (lets);
//   - those peers are online and have a DERP region.
//
// A DERP region is known from the netmap's HomeDERP or, on Tailscale's
// cloud control plane where SelfNode.HomeDERP can stay zero, from
// magicsock's Relay region code in `tailscale status --json` (the
// Tailscale engine fills SelfRelay and Relay from it).
//
// A peer in the list before headscale has learned its DERP region (or
// while it's offline) is not reachable: on 0.29.6 a first probe could
// start then, fail its WireGuard handshake, and wait for the rekey
// timeout, past the probe's own. The peers are judged from the filters,
// once every filter shows this apply. Peers it has beyond those, such as
// through SSH rules, are fine. read returns a node's netmap, by its place in
// nodes. At the bound it returns a *NotReadyError.
func WaitReady(ctx context.Context, nodes []Node, read func(ctx context.Context, i int) (Netmap, error), port uint16, w Wait) error {
	return waitReady(ctx, nodes, read, port, w, nil, nil)
}

// waitReady is WaitReady for a lab where served is behind its nodes, and with more,
// waits in the same bound until that finds nothing missing either: the node it's
// missing on and what, or why that couldn't be read.
func waitReady(ctx context.Context, nodes []Node, read func(ctx context.Context, i int) (Netmap, error), port uint16, w Wait, served []Served, more func(ctx context.Context, nm []Netmap) (node, lacks string, err error)) error {
	ctx, cancel := context.WithTimeout(ctx, w.Bound)
	defer cancel()
	// prev is the last reason a poll found the lab not ready. A read that
	// fails only because the wait's context expired at the bound says
	// nothing about readiness, so it must not hide prev.
	var prev *NotReadyError
	unread := func(node string, err error) *NotReadyError {
		if prev != nil && ctx.Err() != nil &&
			(errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			return prev
		}
		return &NotReadyError{Node: node, Reason: err.Error()}
	}
	for {
		nm := make([]Netmap, len(nodes))
		var last *NotReadyError
		for i, n := range nodes {
			m, err := read(ctx, i)
			lacks := m.Lacks(n, port)
			switch {
			case err != nil:
				last = unread(n.Name, err)
			case lacks != "":
				last = &NotReadyError{Node: n.Name, Reason: lacks}
			case m.SelfHomeDERP == 0 && m.SelfRelay == "":
				last = &NotReadyError{Node: n.Name, Reason: "its DERP region is unknown in both its network map and status yet"}
			}
			if last != nil {
				break
			}
			nm[i] = m
		}
		if last == nil {
			last = missingPeer(nodes, nm, served)
		}
		if last == nil && more != nil {
			if node, lacks, err := more(ctx, nm); err != nil {
				last = unread(node, err)
			} else if lacks != "" {
				last = &NotReadyError{Node: node, Reason: lacks}
			}
		}
		if last == nil {
			return nil
		}
		prev = last
		select {
		case <-ctx.Done():
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				last.Reason += fmt.Sprintf(" (waited %s)", w.Bound)
				return last
			}
			return ctx.Err()
		case <-time.After(w.Poll):
		}
	}
}

// missingPeer finds a node missing a peer its filters say it should have,
// or a peer that isn't online with a DERP region yet.
func missingPeer(nodes []Node, nm []Netmap, served []Served) *NotReadyError {
	for i := range nm {
		for j := range nm {
			if i == j {
				continue
			}
			if !lets(nodes[i], nm[i], nm[j], served) && !lets(nodes[j], nm[j], nm[i], served) {
				continue
			}
			peer, has := findPeer(nm[i], nm[j].Self)
			switch {
			case !has:
				return &NotReadyError{Node: nodes[i].Name, Reason: "its peers don't include " + nodes[j].Name + " yet"}
			case !peer.Online:
				return &NotReadyError{Node: nodes[i].Name, Reason: "its peer " + nodes[j].Name + " isn't online yet"}
			case peer.HomeDERP == 0 && peer.Relay == "":
				return &NotReadyError{Node: nodes[i].Name, Reason: "its peer " + nodes[j].Name + " has no DERP region in its network map or status yet"}
			}
		}
	}
	return nil
}

// lets says whether a node's filter lets another one in, so that the two have to be
// peers. Every rule in a filter is about the node itself or a route of its own, so
// its source is enough. An exit node's route is everything, and headscale 0.29.6
// gives it every rule there is, those of autogroup:self for other people's devices
// included, and makes no peers of it for them. There a rule counts for the node's
// own addresses, and for what's behind it.
func lets(n Node, nm Netmap, from Netmap, served []Served) bool {
	if !slices.Contains(nm.Routes, model.ExitRoute) {
		return slices.ContainsFunc(nm.Filter.Rules, func(r FilterRule) bool { return slices.ContainsFunc(from.Self, r.SrcAdmits) })
	}
	return slices.ContainsFunc(from.Self, func(a netip.Addr) bool {
		return slices.ContainsFunc(nm.Self, func(own netip.Addr) bool { return nm.Filter.Admits(a, 0, 0, own) }) ||
			slices.ContainsFunc(served, func(s Served) bool { return s.Router == n.Name && s.letsIn(nm.Filter, a) })
	})
}

func findPeer(nm Netmap, addrs []netip.Addr) (Peer, bool) {
	for _, p := range nm.Peers {
		if slices.ContainsFunc(p.Addrs, func(a netip.Addr) bool { return slices.Contains(addrs, a) }) {
			return p, true
		}
	}
	return Peer{}, false
}
