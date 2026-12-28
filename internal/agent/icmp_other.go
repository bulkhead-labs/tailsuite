//go:build !linux

package agent

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

// dialPing is for Linux only, as bindToInterface is.
func dialPing(netip.Addr, string) (*net.UDPConn, error) {
	return nil, fmt.Errorf("opening a ping socket: not supported on %s", runtime.GOOS)
}
