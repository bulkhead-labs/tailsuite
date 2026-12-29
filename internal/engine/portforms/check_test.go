package portforms

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// fakeLab is an engine that reads a policy as the docs do, apart from its
// oddities. Each is keyed by a rule, as key writes it, and there only while a
// policy with that rule is.
type fakeLab struct {
	t *testing.T
	// policy is what the nodes hold, and rules its cases' keys.
	policy *policy.File
	rules  []string

	compiles map[string]Opens  // what the rule opens, if not what the docs say
	rejected map[string]string // what Ask answers
	unsaved  map[string]bool   // Set fails
	stuck    map[string]bool   // no node ever gets the policy
	unready  map[string]bool   // its source is never the target's peer
	silent   map[string]bool   // its source's pings to the target get lost
	leaks    map[string]bool   // port 8079 is open over TCP, whatever the filter says
	deaf     map[string]bool   // control's TCP probes of port 8079 get lost
	gone     map[string]bool   // results of the source's probes are lost
	noAnswer bool              // Ask never answers
	down     bool              // Set never returns

	saved int
}

func key(ip []string, proto, ports string) string {
	if ip != nil {
		return strings.Join(ip, " ")
	}
	return strings.TrimSpace(proto + " " + ports)
}

func addr(device string) netip.Addr {
	return netip.AddrFrom4([4]byte{100, 64, 0, byte(slices.Index(Devices(), device) + 1)}) //nolint:gosec // G115: six devices
}

func device(tag string) string { return strings.TrimPrefix(tag, "tag:") }

// eachRule calls do for every case's rule in a policy.
func eachRule(f *policy.File, do func(source, key string, read []policy.Ports)) {
	for _, g := range f.Policy.Grants {
		var read []policy.Ports
		for _, e := range g.IP {
			p, _ := policy.GrantPorts(e)
			read = append(read, p)
		}
		if slices.Contains(Sources, device(g.Src[0])) {
			do(device(g.Src[0]), key(g.IP, "", ""), read)
		}
	}
	for _, a := range f.Policy.ACLs {
		src, dst := slices.Concat(a.Src, a.Users), slices.Concat(a.Dst, a.Ports)
		ports := strings.TrimPrefix(dst[0], Tag(Target)+":")
		read, _ := policy.ACLPorts(a.Proto, ports)
		do(device(src[0]), key(nil, a.Proto, ports), read)
	}
}

func (l *fakeLab) parse(src []byte) (*policy.File, []string) {
	f := parse(l.t, src)
	var keys []string
	eachRule(f, func(_, key string, _ []policy.Ports) { keys = append(keys, key) })
	return f, keys
}

func has(odd map[string]bool, keys []string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { return odd[k] })
}

func (l *fakeLab) ask(ctx context.Context, src []byte) (string, error) {
	if l.noAnswer {
		<-ctx.Done()
		return "", ctx.Err()
	}
	time.Sleep(300 * time.Millisecond)
	_, keys := l.parse(src)
	for _, k := range keys {
		if l.rejected[k] != "" {
			return l.rejected[k], nil
		}
	}
	return "", nil
}

func (l *fakeLab) set(ctx context.Context, src []byte) error {
	if l.down {
		<-ctx.Done()
		return ctx.Err()
	}
	time.Sleep(300 * time.Millisecond)
	f, keys := l.parse(src)
	if has(l.unsaved, keys) {
		return errors.New("status 400: not this one")
	}
	if !has(l.stuck, keys) {
		l.policy, l.rules = f, keys
	}
	l.saved++
	return nil
}

// opens is what each source's rule compiles to.
func (l *fakeLab) opens() map[string]Opens {
	out := map[string]Opens{}
	eachRule(l.policy, func(source, key string, read []policy.Ports) {
		if odd, ok := l.compiles[key]; ok {
			out[source] = odd
			return
		}
		o := Opens{}
		for _, p := range read {
			protocols := slices.Clone(p.Protocols)
			if len(protocols) > 1 {
				protocols = []string{"1", "6", "17", "58"}
			}
			for _, name := range protocols {
				n, ok := numbers[name]
				if !ok {
					n, _ = strconv.Atoi(name)
				}
				o[n] = append(o[n], engine.PortRange{First: uint16(p.First), Last: uint16(p.Last)}) //nolint:gosec // G115: the reader's ports are 0 to 65535
			}
		}
		out[source] = o
	})
	return out
}

func (l *fakeLab) netmap(ctx context.Context, name string) (engine.Netmap, error) {
	if err := ctx.Err(); err != nil {
		return engine.Netmap{}, err
	}
	time.Sleep(50 * time.Millisecond)
	every := engine.PortRange{First: 0, Last: 65535}
	nm := engine.Netmap{Self: []netip.Addr{addr(name)}, SelfHomeDERP: 1}
	rule := func(from, to string, ports engine.PortRange, proto ...int) {
		nm.Filter.Rules = append(nm.Filter.Rules, engine.FilterRule{SrcIPs: []string{from}, DstPorts: []engine.DstPort{{IP: to, Ports: ports}}, IPProto: proto})
	}
	rule(addr(Control).String(), "*", every)
	marker := l.policy.Policy.Grants[len(l.policy.Policy.Grants)-1]
	port, err := strconv.ParseUint(strings.TrimPrefix(marker.IP[0], "tcp:"), 10, 16)
	if err != nil {
		l.t.Fatalf("no marker: %v", err)
	}
	rule(marker.Src[0], "*", engine.PortRange{First: uint16(port), Last: uint16(port)}, tcp)
	if name == Target {
		for source, opens := range l.opens() {
			for p, ranges := range opens {
				for _, r := range ranges {
					rule(addr(source).String(), addr(Target).String(), r, p)
				}
			}
		}
	}
	for _, d := range Devices() {
		if d == name || (has(l.unready, l.rules) && name == Target && d != Control) {
			continue
		}
		nm.Peers = append(nm.Peers, engine.Peer{Addrs: []netip.Addr{addr(d)}, Online: true, HomeDERP: 1})
	}
	return nm, nil
}

func (l *fakeLab) probe(ctx context.Context, from string, spec agent.ProbeSpec) (agent.ProbeResult, error) {
	var to string
	for _, d := range Devices() {
		if addr(d).String() == spec.Host {
			to = d
		}
	}
	var mine string
	eachRule(l.policy, func(source, key string, _ []policy.Ports) {
		if source == from {
			mine = key
		}
	})
	if l.gone[mine] && to == Target && spec.Proto == "udp" {
		<-ctx.Done()
		return agent.ProbeResult{}, ctx.Err()
	}
	number := map[string]int{"icmp": icmp, "tcp": tcp, "udp": udp}[spec.Proto]
	port := uint16(spec.Port) //nolint:gosec // G115: one of Ports
	open := from == to || from == Control
	if to == Target && from != to && from != Control {
		opens := l.opens()[from]
		open = opens.Has(number, port) || (spec.Proto == "icmp" && len(opens) > 0)
	}
	switch {
	case l.silent[mine] && to == Target && spec.Proto == "icmp":
		open = false
	case l.leaks[mine] && to == Target && spec.Proto == "tcp" && port == 8079:
		open = true
	case has(l.deaf, l.rules) && from == Control && spec.Proto == "tcp" && port == 8079:
		open = false
	}
	if open {
		time.Sleep(10 * time.Millisecond)
		return agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: to}, nil
	}
	select {
	case <-ctx.Done():
		return agent.ProbeResult{}, ctx.Err()
	case <-time.After(time.Duration(spec.Timeout)):
		return agent.ProbeResult{Outcome: agent.Timeout, Sent: 3}, nil
	}
}

// TestOneOddAnswerCostsOneCase runs the check on an engine that answers oddly
// for some rules, within the time the real service's run has. Each case is
// reported once, only the odd ones fail, and no odd one passes.
func TestOneOddAnswerCostsOneCase(t *testing.T) {
	for _, tc := range []struct {
		name string
		lab  fakeLab
		// fail holds part of what's said of each case that must fail, by key.
		fail map[string]string
		// all fails every case, with this.
		all string
	}{
		{name: "nothing odd"},
		{
			name: "forms that open nothing",
			lab:  fakeLab{compiles: map[string]Opens{"sctp:*": {}, "igmp *": {}, "255:*": {}}},
			fail: map[string]string{"sctp:*": "the target's filter opens map[]", "igmp *": "the target's filter opens map[]", "255:*": "the target's filter opens map[]"},
		},
		{
			name: "a form that opens more",
			lab:  fakeLab{compiles: map[string]Opens{"tcp:8080": over([]int{tcp}, engine.PortRange{First: 8079, Last: 8080})}},
			fail: map[string]string{"tcp:8080": "closed, and not dropped"},
		},
		{
			name: "an app grant that opens a port",
			lab:  fakeLab{compiles: map[string]Opens{"": over([]int{tcp}, engine.PortRange{First: 80, Last: 80})}},
			fail: map[string]string{"": "the target's filter opens"},
		},
		{
			name: "rejected",
			lab:  fakeLab{rejected: map[string]string{"47,8080-8090": "no lists", "gre:*": "no gre"}},
			fail: map[string]string{"47,8080-8090": "doesn't take it: no lists", "gre:*": "doesn't take it: no gre"},
		},
		{
			name: "taken, and then not saved",
			lab:  fakeLab{unsaved: map[string]bool{"47:*": true}},
			fail: map[string]string{"47:*": "wasn't saved: status 400"},
		},
		{
			name: "a policy no node ever gets",
			lab:  fakeLab{stuck: map[string]bool{"47:*": true, "egp *": true}},
			fail: map[string]string{"47:*": "isn't this policy's", "egp *": "isn't this policy's"},
		},
		{
			// It passes: the target holds the policy, and every probe and
			// control was answered as it should be.
			name: "a peer that never shows",
			lab:  fakeLab{unready: map[string]bool{"47:*": true}},
		},
		{
			name: "a ping that never gets through",
			lab:  fakeLab{silent: map[string]bool{"47:*": true}},
			fail: map[string]string{"47:*": "no tunnel"},
		},
		{
			name: "a port open past the filter",
			lab:  fakeLab{leaks: map[string]bool{"udp:*": true}},
			fail: map[string]string{"udp:*": "closed, and not dropped"},
		},
		{
			name: "no positive control",
			lab:  fakeLab{deaf: map[string]bool{"udp:*": true}},
			fail: map[string]string{"udp:*": "positive control isn't answered"},
		},
		{
			name: "results that never come back",
			lab:  fakeLab{gone: map[string]bool{"udp:*": true}},
			fail: map[string]string{"udp:*": "result was lost"},
		},
		{name: "no answer on any policy", lab: fakeLab{noAnswer: true}},
		{name: "no policy is ever saved", lab: fakeLab{down: true}, all: "wasn't saved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := tc.lab
				l.t = t
				first, _, err := engine.WithMarker(Policy(nil), 41000)
				if err != nil {
					t.Fatal(err)
				}
				l.policy, l.rules = l.parse(first)
				nodes := map[string]Node{}
				for _, d := range Devices() {
					nodes[d] = Node{IPv4: addr(d)}
				}
				reports := map[string]int{}
				c := &checker{
					Lab: Lab{
						Nodes: nodes, Marker: 41000,
						Lower: func(src []byte) ([]byte, error) { return src, nil },
						Ask:   l.ask, Set: l.set, Netmap: l.netmap,
					},
					probe: l.probe,
					log:   t.Logf,
					report: func(cs Case, problems []string) {
						reports[cs.Name()]++
						want, odd := tc.fail[key(cs.IP, cs.Proto, cs.Ports)]
						if tc.all != "" {
							want, odd = tc.all, true
						}
						if odd != (len(problems) > 0) || !strings.Contains(strings.Join(problems, "\n"), want) {
							t.Errorf("%s: %q, want %q", cs.Name(), problems, want)
						}
					},
				}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				start := time.Now()
				c.run(ctx, Cases())
				t.Logf("took %s, with %d policies saved", time.Since(start), l.saved)
				if ctx.Err() != nil && tc.all == "" {
					t.Error("it ran out of time")
				}
				for _, cs := range Cases() {
					if reports[cs.Name()] != 1 {
						t.Errorf("%s was reported %d times", cs.Name(), reports[cs.Name()])
					}
				}
			})
		})
	}
}

// A step that never ends gets its share of the time, and no more.
func TestShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
		defer cancel()
		start := time.Now()
		for n := 4; n > 0; n-- {
			sctx, cancel := share(ctx, n, time.Hour)
			<-sctx.Done()
			cancel()
			if got, want := time.Since(start), time.Duration(5-n)*25*time.Second; got != want {
				t.Errorf("%d left after %s, want %s", n-1, got, want)
			}
		}
	})
}

// Requests that hang cost only their own answers, even the first ones.
func TestBadAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bad := BadRules()
		var asked atomic.Int32
		answers := badAnswers(t.Context(), func(ctx context.Context, pol []byte) (string, error) {
			asked.Add(1)
			if err := ctx.Err(); err != nil {
				return "", err
			}
			switch s := string(pol); {
			case strings.Contains(s, `"ip": ["80,443"]`):
				return "no lists\n", nil
			case strings.Contains(s, `"grants"`):
				<-ctx.Done()
				return "", fmt.Errorf("gave up: %w", ctx.Err())
			}
			return "", nil
		}, bad)
		if n := int(asked.Load()); n != len(bad) {
			t.Errorf("asked %d of %d", n, len(bad))
		}
		for i, b := range bad {
			want := "taken"
			if b.Fields == `"ip": ["80,443"]` {
				want = "rejected: no lists"
			} else if b.Section == "grants" {
				want = "no answer: gave up: context deadline exceeded"
			}
			if answers[i] != want {
				t.Errorf("%s {%s}: %q, want %q", b.Section, b.Fields, answers[i], want)
			}
		}
	})
}
