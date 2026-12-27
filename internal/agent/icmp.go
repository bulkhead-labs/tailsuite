package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// A ping is answered by the target's own kernel, once its packet filter has
// let the ping in. The reply names no one, so it counts only if it comes
// from the probed address and carries the probe's random value.

const (
	echoReply   = 0
	echoRequest = 8
	echoHeader  = 8 // type, code, checksum, identifier, sequence number
)

// pingMessage is one ping. The kernel fills in the checksum and the
// identifier of the probe's socket. It's far too short to be fragmented,
// and has to stay so: Tailscale's filter lets later fragments through.
func pingMessage(seq int, payload []byte) []byte {
	b := make([]byte, echoHeader, echoHeader+len(payload))
	b[0] = echoRequest
	binary.BigEndian.PutUint16(b[6:], uint16(seq)) //nolint:gosec // G115: from 1 to sends
	return append(b, payload...)
}

// readEchoReply says why what came back isn't the answer to this probe, or
// nil if it is. The kernel matches a reply to a socket by its identifier
// alone, so everything else is checked here, its source included.
func readEchoReply(b []byte, from, to netip.Addr, sent int, payload []byte) error {
	if from != to {
		return fmt.Errorf("a reply came from %s", from)
	}
	if len(b) < echoHeader || b[0] != echoReply || b[1] != 0 {
		return errors.New("something other than an echo reply came")
	}
	if seq := int(binary.BigEndian.Uint16(b[6:])); seq < 1 || seq > sent {
		return fmt.Errorf("a reply to ping %d came, which wasn't sent", seq)
	}
	if !bytes.Equal(b[echoHeader:], payload) {
		return errors.New("a reply came without this probe's value")
	}
	return nil
}

func probeICMP(ctx context.Context, spec ProbeSpec) ProbeResult {
	to, err := netip.ParseAddr(spec.Host)
	if err != nil {
		return ProbeResult{Outcome: Error, Detail: err.Error()}
	}
	to = to.Unmap()
	conn, err := dialPing(to, spec.Via)
	if err != nil {
		return ProbeResult{Outcome: Error, Detail: err.Error() + "; nothing was sent"}
	}
	defer func() { _ = conn.Close() }()
	return ping(ctx, conn, to, spec.Timeout)
}

// ping pings to on a socket connected to it, until an answer comes or ctx
// ends, budget after it began.
func ping(ctx context.Context, conn *net.UDPConn, to netip.Addr, budget Duration) ProbeResult {
	payload := question(newValue())
	buf := make([]byte, 1024)
	last := 0
	var stray error
	sent, err := exchange(ctx, conn, func(n int) error {
		last = n
		_, err := conn.Write(pingMessage(n, payload))
		return err
	}, func() (bool, error) {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false, err
		}
		if why := readEchoReply(buf[:n], from.Addr().Unmap(), to, last, payload); why != nil {
			stray = why // the probe's own answer may still come
			return false, nil
		}
		return true, nil
	})
	res := ProbeResult{Sent: sent}
	switch {
	case err == nil:
		res.Outcome = Success
	case errors.Is(err, errNoReply) && stray == nil:
		res.Outcome, res.Detail = Timeout, noReply(sent, "ping", budget)
	case errors.Is(err, errNoReply):
		// Something came back, so this isn't silence, and can't be read as
		// a drop.
		res.Outcome, res.Detail = Error, fmt.Sprintf("%s from %s, but %s", noReply(sent, "ping", budget), to, stray)
	default:
		// Never Refused: a ping has no port, so nothing can say it's closed.
		res.Outcome, res.Detail = Error, err.Error()
	}
	return res
}
