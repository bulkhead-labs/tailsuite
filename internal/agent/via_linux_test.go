package agent

import (
	"context"
	"net"
	"strings"
	"syscall"
	"testing"
)

// These tests stay on this machine: a packet sent to one of its own
// addresses never leaves it.

func TestProbesThroughAnInterface(t *testing.T) {
	ctx := context.Background()
	c := session(t, newAgent(t, "server"))
	open := []Listener{local(ProtoTCP, freePort(t)), local(ProtoHTTP, freePort(t)), local(ProtoUDP, freeUDPPort(t))}
	if _, _, err := c.SetListeners(ctx, open); err != nil {
		t.Fatal(err)
	}
	for _, l := range open {
		spec := probeLocal(l.Proto, l.Port)
		spec.Via = "lo"
		if res, err := c.Probe(ctx, spec); err != nil || res.Outcome != Success || res.Peer != "server" {
			t.Errorf("%s through lo = %+v, %v; want success from server", l.Proto, res, err)
		}
		// An interface the node doesn't have isn't a missing route.
		spec.Via = "tailscale9"
		if res, err := c.Probe(ctx, spec); err != nil || res.Outcome != Error || res.NoRoute || !strings.Contains(res.Detail, "tailscale9") {
			t.Errorf("%s through a missing interface = %+v, %v; want an error naming it, without no_route", l.Proto, res, err)
		}
	}
}

// ownAddresses are this machine's addresses that aren't on lo.
func ownAddresses(t *testing.T) []string {
	t.Helper()
	var out []string
	for name, addrs := range interfaceAddrs() {
		for _, a := range addrs {
			if name != "lo" && a.Is4() && !a.IsLoopback() {
				out = append(out, a.String())
			}
		}
	}
	if len(out) == 0 {
		t.Skip("this machine has no IPv4 address beyond loopback")
	}
	return out
}

// The route to an address on another interface doesn't go through lo, so a
// probe held to lo isn't sent, though something would answer it.
func TestNoRouteThroughTheInterface(t *testing.T) {
	ctx := context.Background()
	c := session(t, newAgent(t, "server"))
	// Each listener holds the address it's probed on. On every address, a
	// UDP listener answers from the one the kernel picks, and the host's own
	// NAT rules can make that another.
	var open []Listener
	tcp, web, udp := freePort(t), freePort(t), freeUDPPort(t)
	for _, addr := range ownAddresses(t) {
		open = append(open, Listener{Proto: ProtoTCP, Port: tcp, Addr: addr}, Listener{Proto: ProtoHTTP, Port: web, Addr: addr}, Listener{Proto: ProtoUDP, Port: udp, Addr: addr})
	}
	if _, _, err := c.SetListeners(ctx, open); err != nil {
		t.Fatal(err)
	}
	for _, l := range open {
		spec := ProbeSpec{Proto: l.Proto, Host: l.Addr, Port: l.Port}
		if res, err := c.Probe(ctx, spec); err != nil || res.Outcome != Success || res.NoRoute {
			t.Errorf("%s with no via = %+v, %v; want success", l.Proto, res, err)
		}
		spec.Via = "lo"
		res, err := c.Probe(ctx, spec)
		if err != nil || res.Outcome != Error || !res.NoRoute || !strings.Contains(res.Detail, "network is unreachable") || !strings.Contains(res.Detail, "nothing was sent") {
			t.Errorf("%s through lo = %+v, %v; want no route, and nothing sent", l.Proto, res, err)
		}
	}
}

// The lookup alone isn't enough, since a route can change after it: the
// probe's own socket is bound to the interface.
func TestTheProbesSocketIsBound(t *testing.T) {
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	for via, want := range map[string]int{"lo": lo.Index, "": 0} {
		conn, err := dialer(via).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if got := boundTo(t, conn.(syscall.Conn)); got != want {
			t.Errorf("via %q: the socket is bound to interface %d, want %d", via, got, want)
		}
		_ = conn.Close()
	}
}

// boundTo is the index of the interface a socket is bound to, or 0.
func boundTo(t *testing.T, conn syscall.Conn) int {
	t.Helper()
	const soBindToIfindex = 62 // SO_BINDTOIFINDEX, not in package syscall
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		index, optErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, soBindToIfindex)
	}); err != nil {
		t.Fatal(err)
	}
	if optErr != nil {
		t.Fatal(optErr)
	}
	return index
}
