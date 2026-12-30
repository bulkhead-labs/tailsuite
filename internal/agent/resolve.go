package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	// resolvConf is where a container finds its own name server.
	resolvConf = "/etc/resolv.conf"
	// lookupWait is how long one lookup may take. A client gives up on it, and
	// asks again, after about 5 seconds.
	lookupWait = 10 * time.Second
	// maxAnswer is as long as a UDP packet gets.
	maxAnswer = 64 << 10
)

// nameServer is the first name server that a resolv.conf names.
func nameServer(conf string) (netip.AddrPort, error) {
	for line := range strings.Lines(conf) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("name server: %w", err)
		}
		return netip.AddrPortFrom(a, 53), nil
	}
	return netip.AddrPort{}, errors.New("no name server in " + resolvConf)
}

// Resolve passes lookups on until ctx ends: what comes in on udp and tcp goes to
// the server at to, and the answers go back. It reads and keeps nothing.
//
// The Tailscale engine runs it in a container of its own, for the devices whose
// guard may reject lookups to the computer's name server (decision 0070).
func Resolve(ctx context.Context, udp net.PacketConn, tcp net.Listener, to netip.AddrPort) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _, _ = tcp.Close(), udp.Close() })
	lookup := func(relay func(context.Context)) {
		ctx, cancel := context.WithTimeout(ctx, lookupWait)
		defer cancel()
		relay(ctx)
	}
	go func() {
		for ctx.Err() == nil {
			conn, err := tcp.Accept()
			if err != nil {
				time.Sleep(100 * time.Millisecond) // too many open files, or closed
				continue
			}
			go lookup(func(ctx context.Context) { relayTCP(ctx, conn, to) })
		}
	}()
	buf := make([]byte, maxAnswer)
	for {
		n, from, err := udp.ReadFrom(buf)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			return fmt.Errorf("reading a lookup: %w", err)
		}
		question := bytes.Clone(buf[:n])
		go lookup(func(ctx context.Context) { relayUDP(ctx, udp, from, question, to) })
	}
}

// relayUDP asks one question and passes the answer back. With no answer it stays
// silent, as the name server did, and the client asks again.
func relayUDP(ctx context.Context, back net.PacketConn, from net.Addr, question []byte, to netip.AddrPort) {
	conn, err := dialServer(ctx, "udp", to)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(question); err != nil {
		return
	}
	answer := make([]byte, maxAnswer)
	if n, err := conn.Read(answer); err == nil {
		_, _ = back.WriteTo(answer[:n], from)
	}
}

func relayTCP(ctx context.Context, client net.Conn, to netip.AddrPort) {
	defer func() { _ = client.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	server, err := dialServer(ctx, "tcp", to)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()
	go func() {
		_, _ = io.Copy(server, client)
		_ = server.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(client, server)
}

// dialServer connects to the name server, for as long as ctx lasts.
func dialServer(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, to.String())
	if err != nil {
		return nil, err
	}
	if until, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(until)
	}
	return conn, nil
}

// resolveHere is the resolve command: Resolve on port 53, for this container's own
// name server.
func resolveHere(ctx context.Context) error {
	conf, err := os.ReadFile(resolvConf)
	if err != nil {
		return err
	}
	to, err := nameServer(string(conf))
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	udp, err := lc.ListenPacket(ctx, "udp4", ":53")
	if err != nil {
		return err
	}
	tcp, err := lc.Listen(ctx, "tcp4", ":53")
	if err != nil {
		return err
	}
	return Resolve(ctx, udp, tcp, to)
}
