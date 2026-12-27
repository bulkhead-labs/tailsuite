package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

// A probe whose spec names a Via leaves the node through that interface or
// not at all. That takes two steps:
//
//   - checkRoute looks the route up first, and sends nothing. A socket bound
//     to an interface treats every address as reachable there, so without
//     this step "no route" would look like a drop.
//   - dialer binds the probe's own socket to the interface. A route that
//     changes after the lookup then can't let a packet out another way, or
//     an answer in.

// interfaceName says whether s can be a Linux network interface's name.
func interfaceName(s string) bool {
	return len(s) <= 15 && s != "." && s != ".." && !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r == '/' || r == ':' || r > '~'
	})
}

// checkRoute looks up the node's route to the spec's host. It returns true
// when the probe may be sent, and otherwise the probe's result.
func checkRoute(ctx context.Context, spec ProbeSpec) (ProbeResult, bool) {
	if spec.Via == "" {
		return ProbeResult{}, true
	}
	// Always an Error: nothing has been sent, so nothing can have timed out
	// or been refused, whatever the lookup says.
	fail := func(err error) (ProbeResult, bool) {
		return ProbeResult{Outcome: Error, Detail: err.Error() + "; nothing was sent"}, false
	}
	noRoute := func(why string) (ProbeResult, bool) {
		return ProbeResult{Outcome: Error, NoRoute: true, Detail: fmt.Sprintf("network is unreachable through %s: %s; nothing was sent", spec.Via, why)}, false
	}
	host, err := netip.ParseAddr(spec.Host)
	if err != nil {
		return fail(err)
	}
	host = host.Unmap()
	own, err := usableAddrs(spec.Via, host)
	if err != nil {
		return fail(err)
	}
	// Connecting a UDP socket sends nothing. It makes the kernel look the
	// route up, and pick the address the node would send from. A ping has no
	// port, so its lookup uses one no probe does: discard's.
	if spec.Port == 0 {
		spec.Port = 9
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", target(spec))
	switch {
	case errors.Is(err, syscall.ENETUNREACH):
		return noRoute(fmt.Sprintf("the node has no route to %s", host))
	case err != nil:
		return fail(fmt.Errorf("looking up the route to %s: %w", host, err))
	}
	defer func() { _ = conn.Close() }()
	from, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return fail(fmt.Errorf("looking up the route to %s: unexpected local address %v", host, conn.LocalAddr()))
	}
	if src := from.AddrPort().Addr().Unmap(); !slices.Contains(own, src) {
		return noRoute(fmt.Sprintf("the node would send to %s from %s, another interface's address", host, src))
	}
	return ProbeResult{}, true
}

// usableAddrs are the addresses of the named interface that a probe to host
// could be sent from. An interface that's missing, down or without one is an
// error, never NoRoute: a node whose client isn't running wasn't cut off by
// the policy. A link-local address doesn't count, since the kernel gives a
// new interface one by itself.
func usableAddrs(name string, host netip.Addr) ([]netip.Addr, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", name, err)
	}
	if ifi.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("interface %s is down", name)
	}
	addrs, err := addrsOf(ifi)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", name, err)
	}
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool {
		return a.Is4() != host.Is4() || a.IsLinkLocalUnicast()
	})
	if len(addrs) == 0 {
		return nil, fmt.Errorf("interface %s has no address to reach %s from", name, host)
	}
	return addrs, nil
}

func addrsOf(ifi *net.Interface) ([]netip.Addr, error) {
	list, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// interfaceAddrs are the node's addresses by interface. An interface that's
// down, or that can't be read, is left out: the node may not answer there.
func interfaceAddrs() map[string][]netip.Addr {
	ifis, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := map[string][]netip.Addr{}
	for _, ifi := range ifis {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if addrs, err := addrsOf(&ifi); err == nil && len(addrs) > 0 {
			out[ifi.Name] = addrs
		}
	}
	return out
}

// dialer dials for one probe, from a socket bound to via unless it's empty.
// If the socket can't be bound, the dial fails and nothing is sent.
func dialer(via string) *net.Dialer {
	d := &net.Dialer{}
	if via != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			if err := c.Control(func(fd uintptr) { bindErr = bindToInterface(int(fd), via) }); err != nil {
				return err
			}
			return bindErr
		}
	}
	return d
}
