package agent

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// udpServer answers on a loopback port with whatever reply returns for the
// nth datagram, counted from 1.
func udpServer(t *testing.T, reply func(n int, b []byte) [][]byte) (port int, from func() []int) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sources []int
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 1024)
		for n := 1; ; n++ {
			size, addr, err := conn.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			mu.Lock()
			sources = append(sources, int(addr.Port()))
			mu.Unlock()
			for _, b := range reply(n, slices.Clone(buf[:size])) {
				_, _ = conn.WriteToUDPAddrPort(b, addr)
			}
		}
	})
	t.Cleanup(func() { _ = conn.Close(); wg.Wait() })
	return conn.LocalAddr().(*net.UDPAddr).Port, func() []int {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(sources)
	}
}

func valueOf(b []byte) string {
	v, _ := readQuestion(b)
	return v
}

// A UDP probe's four outcomes, and what each rests on. Silence is a
// timeout, never a refusal, and an answer counts only if it carries this
// probe's value.
func TestUDPProbeOutcomes(t *testing.T) {
	good := func(b []byte) [][]byte { return [][]byte{answer("server", valueOf(b))} }
	other := func() []byte { return answer("server", newValue()) }
	for name, c := range map[string]struct {
		reply   func(n int, b []byte) [][]byte // nil: nothing listens
		want    Outcome
		peer    string
		sent    int
		detail  string
		timeout time.Duration // default 300ms
	}{
		// A case that needs an answer before the next send, or with only
		// one datagram's wait left, gets 2s: the answer window is then
		// 667ms instead of 100ms, so a stalled machine doesn't turn it
		// into a timeout or change how many it sent.
		"answered":             {reply: func(_ int, b []byte) [][]byte { return good(b) }, want: Success, peer: "server", sent: 1, timeout: 2 * time.Second},
		"the first two lost":   {reply: func(n int, b []byte) [][]byte { return good(b)[:n/3] }, want: Success, peer: "server", sent: 3, timeout: 2 * time.Second},
		"silent":               {reply: func(int, []byte) [][]byte { return nil }, want: Timeout, sent: 3, detail: "no reply to 3 datagrams in 300ms: a timeout, not a refusal"},
		"nothing listens":      {want: Refused, sent: 1, detail: "port unreachable"},
		"another probe's":      {reply: func(int, []byte) [][]byte { return [][]byte{other()} }, want: Success, sent: 3},
		"another's, then ours": {reply: func(_ int, b []byte) [][]byte { return append([][]byte{other()}, good(b)...) }, want: Success, peer: "server", sent: 1, timeout: 2 * time.Second},
		"a plain echo":         {reply: func(_ int, b []byte) [][]byte { return [][]byte{b} }, want: Success, sent: 3},
		"no name":              {reply: func(_ int, b []byte) [][]byte { return [][]byte{answer("", valueOf(b))} }, want: Success, sent: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var to int
			if c.reply != nil {
				to, _ = udpServer(t, c.reply)
			} else {
				to = freeUDPPort(t)
			}
			timeout := c.timeout
			if timeout == 0 {
				timeout = 300 * time.Millisecond
			}
			spec := probeLocal(ProtoUDP, to)
			spec.Timeout = Duration(timeout)
			res := newAgent(t, "prober").Probe(context.Background(), spec)
			if res.Outcome != c.want || res.Peer != c.peer || res.Sent != c.sent || res.Connected || !strings.Contains(res.Detail, c.detail) || (c.detail == "") != (res.Detail == "") {
				t.Errorf("probe = %+v; want %s, peer %q, %d sent, saying %q", res, c.want, c.peer, c.sent, c.detail)
			}
		})
	}
}

// freeUDPPort returns a UDP port nothing listens on, from the test pool.
// It's below the range probes send from, so no probe can take it.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	return testPorts.get(t)
}

// An answer from any other port isn't the probed one's.
func TestUDPProbeIgnoresOtherSenders(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	probed, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = elsewhere.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() { _ = probed.Close() }()
	wg.Go(func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := probed.ReadFromUDP(buf)
			if err != nil {
				return // closed
			}
			_, _ = elsewhere.WriteToUDP(answer("server", valueOf(buf[:n])), from)
		}
	})
	to := probed.LocalAddr().(*net.UDPAddr).Port
	spec := probeLocal(ProtoUDP, to)
	spec.Timeout = Duration(150 * time.Millisecond)
	if res := newAgent(t, "prober").Probe(context.Background(), spec); res.Outcome != Timeout {
		t.Errorf("probe = %+v, want a timeout", res)
	}
}

// A probe cut short by its session isn't a timeout: it didn't wait long
// enough to say that nothing answers.
func TestACancelledUDPProbeIsAnError(t *testing.T) {
	to, _ := udpServer(t, func(int, []byte) [][]byte { return nil })
	for _, after := range []time.Duration{0, 100 * time.Millisecond} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(after, cancel)
		start := time.Now()
		res := newAgent(t, "prober").Probe(ctx, probeLocal(ProtoUDP, to))
		if res.Outcome != Error || time.Since(start) > time.Second {
			t.Errorf("cancelled after %s: %+v in %s, want an error at once", after, res, time.Since(start))
		}
	}
}

// Every probe has a source port of its own, for as long as the agent runs.
func TestUDPSourcePortsAreNeverReused(t *testing.T) {
	ctx := context.Background()
	to, sources := udpServer(t, func(_ int, b []byte) [][]byte { return [][]byte{answer("server", valueOf(b))} })
	a := newAgent(t, "prober")
	const probes = 300
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range probes / 6 {
				if res := a.Probe(ctx, probeLocal(ProtoUDP, to)); res.Outcome != Success || res.Sent != 1 {
					t.Errorf("probe = %+v, want success", res)
				}
			}
		})
	}
	wg.Wait()
	first, last := ephemeralPorts()
	seen := map[int]bool{}
	for _, p := range sources() {
		if seen[p] || p < first || p > last {
			t.Errorf("source port %d: used before %v, want a new one from %d to %d", p, seen[p], first, last)
		}
		seen[p] = true
	}
	if len(seen) != probes {
		t.Errorf("%d source ports for %d probes", len(seen), probes)
	}

	// A port something else holds is passed over. With none left, nothing is
	// sent, and it's an error, never silence.
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	a.ports.left = []int{freeUDPPort(t), busy.LocalAddr().(*net.UDPAddr).Port} // taken from the end
	if res := a.Probe(ctx, probeLocal(ProtoUDP, to)); res.Outcome != Success {
		t.Errorf("with one port busy and one free: %+v, want success", res)
	}
	before := len(sources())
	res := a.Probe(ctx, probeLocal(ProtoUDP, to))
	if res.Outcome != Error || res.Sent != 0 || !strings.Contains(res.Detail, "source port") || len(sources()) != before {
		t.Errorf("with no port left: %+v, want an error and nothing sent", res)
	}
}

// One port can have a TCP listener and a UDP one. They come and go apart.
func TestTCPAndUDPShareAPort(t *testing.T) {
	ctx := context.Background()
	c := session(t, newAgent(t, "server"))
	p := freeUDPPort(t)
	reached := func(proto string) bool {
		spec := probeLocal(proto, p)
		spec.Timeout = Duration(300 * time.Millisecond)
		res, err := c.Probe(ctx, spec)
		if err != nil || (res.Outcome != Success && res.Outcome != Refused) {
			t.Errorf("%s: %+v, %v", proto, res, err)
		}
		return res.Outcome == Success && res.Peer == "server"
	}
	for _, step := range [][]string{{ProtoTCP, ProtoUDP}, {ProtoHTTP, ProtoUDP}, {ProtoUDP}, {ProtoHTTP}, {ProtoUDP, ProtoTCP}, {}} {
		var want []Listener
		for _, proto := range step {
			want = append(want, local(proto, p))
		}
		open, _, err := c.SetListeners(ctx, want)
		if err != nil || !sameSet(open, want) {
			t.Fatalf("%v: open = %+v, %v", step, open, err)
		}
		if got := reached(ProtoUDP); got != slices.Contains(step, ProtoUDP) {
			t.Errorf("listening %v: UDP reached %v", step, got)
		}
		tcp := ProtoTCP
		if slices.Contains(step, ProtoHTTP) {
			tcp = ProtoHTTP
		}
		if got := reached(tcp); got != slices.Contains(step, tcp) {
			t.Errorf("listening %v: %s reached %v", step, tcp, got)
		}
	}
	if _, _, err := c.SetListeners(ctx, []Listener{local(ProtoUDP, p), local(ProtoUDP, p)}); err == nil {
		t.Error("two UDP listeners on one port were accepted")
	}
}

// Two listeners that answered each other would never stop. A listener
// answers only a probe's question, and no answer is one.
func TestUDPListenersNeverAnswerEachOther(t *testing.T) {
	v := newValue()
	for _, node := range []string{"server", "", questionPrefix, "tailsuite-probe " + v, v} {
		if got, ok := readQuestion(answer(node, v)); ok {
			t.Errorf("the answer of a node named %q reads as a question (%q)", node, got)
		}
	}
	for _, b := range []string{"", "\n", questionPrefix, questionPrefix + v, questionPrefix + v + "\n\n", questionPrefix + v + v + "\n", questionPrefix + v[:30] + "zz\n", " " + questionPrefix + v + "\n"} {
		if _, ok := readQuestion([]byte(b)); ok {
			t.Errorf("%q reads as a question", b)
		}
	}
	if got, ok := readQuestion(question(v)); !ok || got != v {
		t.Errorf("a question reads as %q, %v", got, ok)
	}

	// Over the wire: a listener stays silent for another's answer, and goes
	// on to answer a question.
	a := newAgent(t, "server")
	p := freeUDPPort(t)
	if _, _, err := a.SetListeners([]Listener{local(ProtoUDP, p)}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, b := range [][]byte{answer("other", v), []byte("hello\n"), question(v)} {
		if _, err := conn.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if node, ok := readAnswer(buf[:n], v); !ok || node != "server" {
		t.Errorf("first reply = %q, want the answer to the question", buf[:n])
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := conn.Read(buf); err == nil {
		t.Errorf("a second reply, to something that wasn't a question: %q", buf[:n])
	}
}
