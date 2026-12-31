package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only the echo reply to one of this probe's own pings, from the address it
// was sent to, is an answer.
func TestReadEchoReply(t *testing.T) {
	to, other := netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("100.64.0.4")
	payload := question(newValue())
	reply := func(change func(b []byte)) []byte {
		b := pingMessage(2, payload)
		b[0] = echoReply
		if change != nil {
			change(b)
		}
		return b
	}
	good := reply(nil)
	if err := readEchoReply(good, to, to, 2, payload); err != nil {
		t.Errorf("the probe's own answer: %v", err)
	}
	if err := readEchoReply(good, to, to, 3, payload); err != nil {
		t.Errorf("a late answer to an earlier ping of the same probe: %v", err)
	}
	for name, c := range map[string]struct {
		b    []byte
		from netip.Addr
		sent int
		want string
	}{
		"another source":     {good, other, 2, "from 100.64.0.4"},
		"an echo request":    {pingMessage(2, payload), to, 2, "other than an echo reply"},
		"another type":       {reply(func(b []byte) { b[0] = 3 }), to, 2, "other than an echo reply"},
		"another code":       {reply(func(b []byte) { b[1] = 1 }), to, 2, "other than an echo reply"},
		"too short":          {good[:echoHeader-1], to, 2, "other than an echo reply"},
		"empty":              {nil, to, 2, "other than an echo reply"},
		"a ping not sent":    {good, to, 1, "ping 2"},
		"ping 0":             {reply(func(b []byte) { b[7] = 0 }), to, 2, "ping 0"},
		"another value":      {append(good[:echoHeader:echoHeader], question(newValue())...), to, 2, "value"},
		"one byte different": {reply(func(b []byte) { b[len(b)-2] ^= 1 }), to, 2, "value"},
		"cut short":          {good[:len(good)-1], to, 2, "value"},
		"no value":           {good[:echoHeader], to, 2, "value"},
		"more than was sent": {append(good[:len(good):len(good)], 0), to, 2, "value"},
	} {
		if err := readEchoReply(c.b, c.from, to, c.sent, payload); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error saying %q", name, err, c.want)
		}
	}
	// Small enough that nothing on the way ever splits it.
	if n := len(pingMessage(sends, payload)); n > 100 {
		t.Errorf("a ping carries %d bytes, want at most 100", n)
	}
}

// What a ping's outcome rests on. A UDP socket on loopback stands in for
// the ping socket, so a test can answer however it likes: package net
// treats the two alike.
func TestPingOutcomes(t *testing.T) {
	reply := func(b []byte) []byte {
		b = slices.Clone(b)
		b[0] = echoReply
		return b
	}
	wrong := func(b []byte) []byte {
		b = reply(b)
		b[len(b)-2] ^= 1
		return b
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	for name, c := range map[string]struct {
		reply   func(n int, b []byte) [][]byte // nil: a port unreachable
		to      netip.Addr
		want    Outcome
		sent    int
		detail  string
		timeout time.Duration // default 300ms
	}{
		// A case that needs an answer before the next ping, or with only
		// one ping's wait left, gets 2s: the answer window is then 667ms
		// instead of 100ms, so a stalled machine doesn't change the result.
		"answered":             {reply: func(_ int, b []byte) [][]byte { return [][]byte{reply(b)} }, to: loopback, want: Success, sent: 1, timeout: 2 * time.Second},
		"the first two lost":   {reply: func(n int, b []byte) [][]byte { return [][]byte{reply(b)}[:n/3] }, to: loopback, want: Success, sent: 3, timeout: 2 * time.Second},
		"silent":               {reply: func(int, []byte) [][]byte { return nil }, to: loopback, want: Timeout, sent: 3, detail: "no reply to 3 pings in 300ms"},
		"another value":        {reply: func(_ int, b []byte) [][]byte { return [][]byte{wrong(b)} }, to: loopback, want: Error, sent: 3, detail: "without this probe's value"},
		"another's, then ours": {reply: func(_ int, b []byte) [][]byte { return [][]byte{wrong(b), reply(b)} }, to: loopback, want: Success, sent: 1, timeout: 2 * time.Second},
		"another source":       {reply: func(_ int, b []byte) [][]byte { return [][]byte{reply(b)} }, to: netip.MustParseAddr("127.0.0.9"), want: Error, sent: 3, detail: "a reply came from 127.0.0.1"},
		"turned away":          {to: loopback, want: Error, sent: 1, detail: "connection refused"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			port := 0
			if c.reply != nil {
				port, _ = udpServer(t, c.reply)
			} else {
				port = freeUDPPort(t)
			}
			conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			budget := c.timeout
			if budget == 0 {
				budget = 300 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			res := ping(ctx, conn, c.to, Duration(budget))
			if res.Outcome != c.want || res.Peer != "" || res.Sent != c.sent || !strings.Contains(res.Detail, c.detail) || (c.detail == "") != (res.Detail == "") {
				t.Errorf("ping = %+v; want %s, %d sent, saying %q", res, c.want, c.sent, c.detail)
			}
		})
	}
}
