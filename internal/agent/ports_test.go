package agent

import (
	"context"
	mathrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"testing"
)

// testPorts hands out loopback ports to tests, each one once per test
// binary. The ports are below the kernel's ephemeral range, so no other
// `:0` listener or outgoing socket on the machine can take one between the
// free check and the test opening it, and the used list stops two calls,
// parallel tests included, from ever getting the same port.
var testPorts portPool

type portPool struct {
	once  sync.Once
	mu    sync.Mutex
	next  int
	ports []int
}

func (p *portPool) init() {
	first, _ := ephemeralPorts()
	ports := make([]int, 0, max(0, first-1024))
	for port := 1024; port < first; port++ {
		ports = append(ports, port)
	}
	mathrand.Shuffle(len(ports), func(i, j int) { ports[i], ports[j] = ports[j], ports[i] }) //nolint:gosec // G404: spreads the ports out; nothing secret
	p.ports = ports
}

// free reports whether nothing holds the port for TCP or UDP on loopback.
func (p *portPool) free(port int) bool {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (p *portPool) get(t *testing.T) int {
	t.Helper()
	p.once.Do(p.init)
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.next < len(p.ports) {
		port := p.ports[p.next]
		p.next++
		if p.free(port) {
			return port
		}
	}
	t.Fatal("no free test port left below the kernel's ephemeral range")
	return 0
}
