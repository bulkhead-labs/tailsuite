package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A UDP probe asks with a random value of its own, and a tailsuite listener
// answers with its node's name and that value. So an answer is tied to the
// probe, and names who gave it. The two formats differ, and a listener
// answers only a question, so two listeners can't answer each other.

// questionPrefix starts a probe's message. The probe's value follows it.
const questionPrefix = "tailsuite-probe "

// newValue is a probe's random value, in hex.
func newValue() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // it never fails: the program stops instead
	return hex.EncodeToString(b[:])
}

// question is what a probe sends. It's far too short to be fragmented.
func question(value string) []byte { return []byte(questionPrefix + value + "\n") }

// readQuestion returns the value in a probe's message.
func readQuestion(b []byte) (value string, ok bool) {
	s, ok := strings.CutPrefix(string(b), questionPrefix)
	if !ok {
		return "", false
	}
	s, ok = strings.CutSuffix(s, "\n")
	if raw, err := hex.DecodeString(s); !ok || err != nil || len(raw) != 16 {
		return "", false
	}
	return s, true
}

// answer is what a node's listener sends back.
func answer(node, value string) []byte { return []byte(bannerPrefix + node + "\n" + value + "\n") }

// readAnswer returns the node an answer names, if it carries the probe's
// value.
func readAnswer(b []byte, value string) (node string, ok bool) {
	s, ok := strings.CutSuffix(string(b), "\n"+value+"\n")
	if !ok {
		return "", false
	}
	node, ok = strings.CutPrefix(s, bannerPrefix)
	return node, ok && node != ""
}

// serveUDP answers every probe's message, and nothing else, until the
// listener closes.
func (a *Agent) serveUDP(conn net.PacketConn) {
	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buf)
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case err != nil:
			time.Sleep(10 * time.Millisecond) // don't spin on an error that stays
			continue
		}
		if value, ok := readQuestion(buf[:n]); ok {
			_, _ = conn.WriteTo(answer(a.node, value), from)
		}
	}
}

// sends is how many times a probe with no connection sends its message, so
// one lost packet doesn't leave it unanswered.
const sends = 3

// errNoReply means a probe's budget ran out with no answer to it.
var errNoReply = errors.New("no reply")

// noReply says what a probe that got no answer sent, and for how long it
// waited.
func noReply(sent int, what string, budget Duration) string {
	if sent != 1 {
		what += "s"
	}
	return fmt.Sprintf("no reply to %d %s in %s", sent, what, time.Duration(budget))
}

// exchange sends a probe's message up to sends times: a second apart, or
// evenly over a budget too short for that. It reads what comes back until
// receive says the probe was answered. It returns how many messages went
// out, and why it stopped: nil once answered, errNoReply when the budget
// ran out.
func exchange(ctx context.Context, conn net.Conn, send func(n int) error, receive func() (answered bool, err error)) (sent int, err error) {
	start := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, errors.New("a probe needs a deadline")
	}
	every := min(time.Second, deadline.Sub(start)/sends)
	_ = conn.SetWriteDeadline(deadline)
	// A probe whose session has ended stops at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	ended := func() error {
		if err := ctx.Err(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errNoReply
	}
	for {
		if err := send(sent + 1); err != nil {
			return sent, fmt.Errorf("sending: %w", err)
		}
		sent++
		wait := deadline
		if sent < sends {
			wait = start.Add(time.Duration(sent) * every)
		}
		_ = conn.SetReadDeadline(wait)
		for {
			if ctx.Err() != nil {
				return sent, ended()
			}
			answered, err := receive()
			if answered {
				return sent, nil
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if sent == sends || ctx.Err() != nil {
					return sent, ended()
				}
				break
			}
			if err != nil {
				return sent, err
			}
		}
	}
}

func (a *Agent) probeUDP(ctx context.Context, spec ProbeSpec) ProbeResult {
	conn, err := a.dialUDP(ctx, spec)
	if err != nil {
		// Never a timeout: nothing has been sent that could go unanswered.
		return ProbeResult{Outcome: Error, Detail: err.Error() + "; nothing was sent"}
	}
	defer func() { _ = conn.Close() }()
	value := newValue()
	buf := make([]byte, 1024)
	peer, stray := "", false
	sent, err := exchange(ctx, conn, func(int) error {
		_, err := conn.Write(question(value))
		return err
	}, func() (bool, error) {
		n, err := conn.Read(buf)
		if err != nil {
			return false, err
		}
		node, ok := readAnswer(buf[:n], value)
		if !ok {
			stray = true // the probe's own answer may still come
			return false, nil
		}
		peer = node
		return true, nil
	})
	res := ProbeResult{Sent: sent}
	switch {
	case err == nil:
		res.Outcome, res.Peer = Success, peer
	case errors.Is(err, syscall.ECONNREFUSED):
		res.Outcome, res.Detail = Refused, fmt.Sprintf("port unreachable came back for %s", target(spec))
	case errors.Is(err, errNoReply) && stray:
		// Something is there, but it isn't a tailsuite listener answering
		// this probe, so it names no one.
		res.Outcome = Success
	case errors.Is(err, errNoReply):
		res.Outcome, res.Detail = Timeout, noReply(sent, "datagram", spec.Timeout)+": a timeout, not a refusal"
	default:
		res.Outcome, res.Detail = Error, err.Error()
	}
	return res
}

// dialUDP opens a probe's socket, from a source port no probe of this
// node has used. The socket is connected, so the kernel drops what comes
// from any other address or port, and reports a port unreachable.
func (a *Agent) dialUDP(ctx context.Context, spec ProbeSpec) (net.Conn, error) {
	d := dialer(spec.Via)
	for {
		port, err := a.ports.next()
		if err != nil {
			return nil, err
		}
		d.LocalAddr = &net.UDPAddr{Port: port}
		conn, err := d.DialContext(ctx, "udp", target(spec))
		if errors.Is(err, syscall.EADDRINUSE) {
			continue // something else in the node has it
		}
		return conn, err
	}
}

// sourcePorts hands out UDP source ports, each one once for as long as the
// agent runs. Tailscale's filter remembers UDP flows, and keeps them when
// the policy changes: a probe that reused a port could ride an earlier
// probe's flow through a policy that now denies it. The kernel's own choice
// does repeat.
type sourcePorts struct {
	mu     sync.Mutex
	loaded bool
	left   []int
}

func (p *sourcePorts) next() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded {
		first, last := ephemeralPorts()
		for port := first; port <= last; port++ {
			p.left = append(p.left, port)
		}
		mathrand.Shuffle(len(p.left), func(i, j int) { p.left[i], p.left[j] = p.left[j], p.left[i] }) //nolint:gosec // G404: spreads the ports out; nothing secret
		p.loaded = true
	}
	if len(p.left) == 0 {
		return 0, errors.New("no unused UDP source port is left on this node: restart the lab")
	}
	port := p.left[len(p.left)-1]
	p.left = p.left[:len(p.left)-1]
	return port, nil
}

// ephemeralPorts is the range the kernel picks source ports from, or the
// range IANA sets aside for that when the kernel doesn't say.
func ephemeralPorts() (first, last int) {
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if n, err := fmt.Sscan(string(b), &first, &last); n == 2 && err == nil && 0 < first && first <= last && last <= 65535 {
			return first, last
		}
	}
	return 49152, 65535
}
