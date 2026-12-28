package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
)

// dialPing opens one of Linux's ping sockets, which send and receive
// nothing but the caller's own pings. The kernel allows them by group, in
// net.ipv4.ping_group_range, and asks for no capability.
//
// The socket is connected, so the kernel reports a ping that was turned
// away. That doesn't make it check where a reply came from.
func dialPing(to netip.Addr, via string) (*net.UDPConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.IPPROTO_ICMP)
	switch {
	case errors.Is(err, os.ErrPermission):
		return nil, fmt.Errorf("the node may not open a ping socket: net.ipv4.ping_group_range has to include its group, %d: %w", os.Getegid(), err)
	case err != nil:
		return nil, fmt.Errorf("opening a ping socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "ping socket")
	defer func() { _ = f.Close() }() // FilePacketConn keeps its own copy
	if via != "" {
		if err := bindToInterface(fd, via); err != nil {
			return nil, err
		}
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Addr: to.As4()}); err != nil {
		return nil, fmt.Errorf("connecting a ping socket to %s: %w", to, err)
	}
	conn, err := net.FilePacketConn(f)
	if err != nil {
		return nil, fmt.Errorf("opening a ping socket: %w", err)
	}
	udp, ok := conn.(*net.UDPConn) // what package net calls any IPv4 datagram socket
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("opening a ping socket: unexpected type %T", conn)
	}
	return udp, nil
}
