package runner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The order of two devices' first probes (0062), in fake time. The scripted
// lab gets a small model of a WireGuard tunnel, so that a run which starts one
// from both ends at once loses its probes. The model is never evidence for a
// verdict, nor for what WireGuard does: TestFirstRunProvesBothDirections is,
// on a real lab.

// wire is that model, between each two nodes. One end alone brings a tunnel up
// in handshake. When the other end starts too before that, neither gets
// anything through for retry.
type wire struct {
	lab *scripted
	// dead, if set, is a tunnel that never comes up.
	dead bool

	mu   sync.Mutex
	up   map[[2]string]time.Time // when each tunnel is up, or will be
	by   map[[2]string]string    // which end is starting it, or "" for both
	sent map[string]time.Time    // when each probe left, by its path
}

const (
	handshake = 2 * time.Millisecond
	retry     = 5 * time.Second
)

// under puts the model under a scripted lab.
func under(s *scripted) *wire {
	w := &wire{lab: s, up: map[[2]string]time.Time{}, by: map[[2]string]string{}, sent: map[string]time.Time{}}
	script := s.reply
	s.reply = func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult {
		if script != nil {
			if res := script(from, to, spec); res != nil {
				return res // the script's own: it never reaches the tunnel
			}
		}
		start := time.Now()
		givesUp := start.Add(time.Duration(spec.Timeout))
		w.mu.Lock()
		w.sent[pathOfProbe(from, to, spec)] = start
		w.mu.Unlock()
		open := s.open
		if from != to && !w.passes(from, to, givesUp) {
			open = nil
		}
		res := (&scripted{nodes: s.nodes, open: open}).probe(from, spec)
		if res.Outcome == agent.Timeout {
			time.Sleep(time.Until(givesUp))
		}
		return &res
	}
	return w
}

func pathOfProbe(from, to string, spec agent.ProbeSpec) string {
	return fmt.Sprintf("%s>%s:%d/%s", from, to, spec.Port, spec.Proto)
}

// passes waits for the tunnel between two nodes, starting it if it's down, and
// says whether it was up by the time given.
func (w *wire) passes(from, to string, by time.Time) bool {
	pair, now := [2]string{min(from, to), max(from, to)}, time.Now()
	w.mu.Lock()
	switch at, known := w.up[pair]; {
	case !known:
		w.up[pair], w.by[pair] = now.Add(handshake), from
	case now.Before(at) && w.by[pair] != from && w.by[pair] != "":
		w.up[pair], w.by[pair] = now.Add(retry), ""
	}
	w.mu.Unlock()
	for {
		w.mu.Lock()
		at := w.up[pair]
		w.mu.Unlock()
		switch now := time.Now(); {
		case w.dead || at.After(by):
			return false
		case !now.Before(at):
			return true
		}
		time.Sleep(time.Until(at))
	}
}

// leftAt is when a probe left, counted from start.
func (w *wire) leftAt(t *testing.T, start time.Time, p string) time.Duration {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	at, ok := w.sent[p]
	if !ok {
		t.Fatalf("%s was never sent: %v", p, w.sent)
	}
	return at.Sub(start)
}

// driving is a runner with its sessions open, for a test that has to say which
// probe goes first. Execute starts its own in no fixed order.
func driving(t *testing.T, s *scripted) *runner {
	t.Helper()
	cfg := s.config()
	cfg.ProbeTimeout = DefaultProbeTimeout
	r := &runner{cfg: cfg, nodes: map[string]engine.Node{}, sessions: map[string]*control.Session{}, gens: map[string]uint64{}, silent: map[string]bool{},
		controls: map[string]*Control{}, filters: map[string]engine.Filter{}, unread: map[string][]error{}, missed: map[string]error{},
		holds: map[string]bool{}, busy: map[string]chan struct{}{}, tunnels: map[[2]string]*tunnel{}}
	for _, n := range s.Nodes() {
		r.nodes[n.Name] = n
	}
	if err := r.declare(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r
}

// everyWay is an allow test for each path between two nodes, both ways, over
// each protocol, and the paths they need open.
func everyWay(a, b string) (tests []suite.Planned, open []string) {
	for _, p := range []string{a + ">" + b, b + ">" + a} {
		from, to, _ := strings.Cut(p, ">")
		open = append(open, p+":80", p+":53/udp")
		tests = append(tests, policyTest(p+":80", suite.Allow, []string{"tcp"}), policyTest(p+":53/udp", suite.Allow, []string{"udp"}),
			plannedPing(p+" ping", from, to, suite.Allow))
	}
	return tests, open
}

// The first run on a lab whose tunnels are all down proves every path both
// ways, over each protocol, and sends each probe once.
func TestBothWaysAtOnce(t *testing.T) {
	// Which of the two goes first is up to the scheduler, so try a few.
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"db", "dns", "laptop"}}
			var tests []suite.Planned
			for _, pair := range [][2]string{{"laptop", "dns"}, {"dns", "db"}, {"laptop", "db"}} {
				ts, open := everyWay(pair[0], pair[1])
				tests, s.open = append(tests, ts...), append(s.open, open...)
			}
			under(s)
			cfg := s.config()
			cfg.Matrix = nil
			run := execute(t, cfg, tests...)
			for _, tr := range run.Tests {
				if tr.Result != Pass {
					t.Errorf("%s is %s (%s)", tr.Name, tr.Result, tr.Reason)
				}
			}
			seen := map[string]int{}
			for _, p := range s.probes() {
				seen[pathOfProbe(p.from, p.to, p.spec)]++
			}
			for p, n := range seen {
				if n != 1 {
					t.Errorf("%s was probed %d times", p, n)
				}
			}
			if len(seen) != len(tests) {
				t.Errorf("%d paths probed, for %d tests: %v", len(seen), len(tests), seen)
			}
		})
	}
}

// A positive control starts as soon as the target's filter is read, and
// nothing else orders it. Here that's the moment a test sends the other way.
func TestAControlWaitsForAProbe(t *testing.T) {
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"db", "dns", "laptop"}, open: []string{"dns>db:5432", "db>dns:80"}}
			s.reply = func(from, to string, _ agent.ProbeSpec) *agent.ProbeResult {
				if from == "laptop" && to == "db" {
					return &agent.ProbeResult{Outcome: agent.Error, NoRoute: true, Detail: "network is unreachable"}
				}
				return nil
			}
			under(s)
			cfg := s.config()
			cfg.Matrix = nil
			run := execute(t, cfg, plannedTest("deny", "laptop>db:5432", suite.Deny), plannedTest("allow", "db>dns:80", suite.Allow))
			for _, tr := range run.Tests {
				if tr.Result != Pass {
					t.Errorf("%s is %s (%s)", tr.Name, tr.Result, tr.Reason)
				}
			}
			// From db itself, it would mean that dns didn't get through.
			if c := run.Tests[0].Pairs[0].Halves[0].Control; c == nil || !c.Alive || c.From != "dns" {
				t.Errorf("the deny's control: %+v, want dns, alive", c)
			}
		})
	}
}

// Who waits for whom, and for how long.
func TestOneEndFirst(t *testing.T) {
	const never = time.Minute // longer than anything waits
	type probe struct {
		at       time.Duration // when it asks for its turn
		from, to string
		lasts    time.Duration // from its turn until it's over
		unsent   bool
		wait     time.Duration // how long it should wait for its turn
	}
	for name, probes := range map[string][]probe{
		"the other way waits until it's over":      {{0, "a", "b", 100 * time.Millisecond, false, 0}, {0, "b", "a", 0, false, 100 * time.Millisecond}},
		"whichever name comes first":               {{0, "b", "a", 100 * time.Millisecond, false, 0}, {0, "a", "b", 0, false, 100 * time.Millisecond}},
		"or for a second":                          {{0, "a", "b", never, false, 0}, {0, "b", "a", 0, false, time.Second}},
		"counted from the first":                   {{0, "a", "b", never, false, 0}, {400 * time.Millisecond, "b", "a", 0, false, 600 * time.Millisecond}},
		"everything the other way waits":           {{0, "a", "b", never, false, 0}, {0, "b", "a", 0, false, time.Second}, {0, "b", "a", 0, false, time.Second}},
		"the same way never waits":                 {{0, "a", "b", never, false, 0}, {0, "a", "b", 0, false, 0}, {time.Millisecond, "a", "b", 0, false, 0}},
		"the same way's end lets nobody go":        {{0, "a", "b", never, false, 0}, {0, "a", "b", 0, false, 0}, {time.Millisecond, "b", "a", 0, false, 999 * time.Millisecond}},
		"another two devices don't wait":           {{0, "a", "b", never, false, 0}, {0, "b", "c", never, false, 0}, {0, "c", "a", 0, false, 0}},
		"a device to itself uses no tunnel":        {{0, "a", "a", never, false, 0}, {0, "a", "a", never, false, 0}, {0, "a", "b", 0, false, 0}},
		"once it's over, nobody waits":             {{0, "a", "b", 0, false, 0}, {time.Second, "a", "b", never, false, 0}, {time.Second, "b", "a", 0, false, 0}},
		"nor 30 seconds later":                     {{0, "a", "b", 0, false, 0}, {30 * time.Second, "a", "b", never, false, 0}, {30 * time.Second, "b", "a", 0, false, 0}},
		"after that, there's a new head start":     {{0, "a", "b", 0, false, 0}, {31 * time.Second, "b", "a", never, false, 0}, {31 * time.Second, "a", "b", 0, false, time.Second}},
		"any probe between them counts":            {{0, "a", "b", 0, false, 0}, {20 * time.Second, "b", "a", 0, false, 0}, {45 * time.Second, "b", "a", never, false, 0}, {45 * time.Second, "a", "b", 0, false, 0}},
		"one that wasn't sent lets the other go":   {{0, "a", "b", 100 * time.Millisecond, true, 0}, {0, "b", "a", 0, false, 100 * time.Millisecond}},
		"and the next one has a head start again":  {{0, "a", "b", 0, true, 0}, {time.Second, "b", "a", never, false, 0}, {time.Second, "a", "b", 0, false, time.Second}},
		"also when it's the same device's again":   {{0, "a", "b", 0, true, 0}, {time.Second, "a", "b", never, false, 0}, {time.Second, "b", "a", 0, false, time.Second}},
		"a later one that wasn't sent changes nil": {{0, "a", "b", 0, false, 0}, {time.Second, "a", "b", 0, true, 0}, {2 * time.Second, "b", "a", never, false, 0}, {2 * time.Second, "a", "b", 0, false, 0}},
	} {
		synctest.Test(t, func(t *testing.T) {
			r := &runner{tunnels: map[[2]string]*tunnel{}}
			var wg sync.WaitGroup
			start := time.Now()
			for i, p := range probes {
				time.Sleep(time.Until(start.Add(p.at)))
				wg.Go(func() {
					over := r.oneEndFirst(t.Context(), p.from, p.to)
					if waited := time.Since(start) - p.at; waited != p.wait {
						t.Errorf("%s: probe %d, %s to %s, waited %s, want %s", name, i, p.from, p.to, waited, p.wait)
					}
					time.Sleep(p.lasts)
					over(!p.unsent)
				})
				synctest.Wait() // it has its turn, or waits for it, before the next one asks
			}
			wg.Wait()
		})
	}
}

// A probe whose phase ends while it waits gives up at once, and never leaves:
// it would have gone before its turn.
func TestAWaitEndsWithItsPhase(t *testing.T) {
	for range 20 { // an ended context stops the client from sending only by chance
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"a", "b"}, open: []string{"b>a:80"}}
			under(s)
			r := driving(t, s)
			defer r.end()
			var wg sync.WaitGroup
			wg.Go(func() { _, _ = r.probe(t.Context(), "a", "b", 80, "tcp") }) // dropped, so it lasts
			synctest.Wait()
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if res, err := r.probe(ctx, "b", "a", 80, "tcp"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 300*time.Millisecond {
				t.Errorf("%+v %v after %s", res, err, time.Since(start))
			}
			wg.Wait()
			if sent := s.probes(); len(sent) != 1 {
				t.Errorf("%d probes were sent, want the first alone: %+v", len(sent), sent)
			}
			if len(r.missed) != 0 {
				t.Errorf("blamed: %v", r.missed)
			}
		})
	}
}

// A first probe that didn't leave says nothing about the tunnel, whatever kept
// it: the next two at once are put in order again, and both get through.
func TestAProbeThatNeverLeft(t *testing.T) {
	for name, never := range map[string]func(*runner, *scripted) error{
		"the node couldn't send it": func(r *runner, s *scripted) error {
			script := s.reply
			s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
				return &agent.ProbeResult{Outcome: agent.Error, Detail: "no source port is left"}
			}
			res, err := r.probe(context.Background(), "a", "b", 53, "udp")
			s.reply = script
			if err != nil || res.Outcome != agent.Error {
				return fmt.Errorf("%+v %w", res, err)
			}
			return nil
		},
		"its phase had ended": func(r *runner, s *scripted) error {
			ended, cancel := context.WithCancel(context.Background())
			cancel()
			before := len(s.probes())
			if _, err := r.probe(ended, "a", "b", 80, "tcp"); err == nil {
				return errors.New("it was answered")
			}
			synctest.Wait()
			if n := len(s.probes()); n != before {
				return fmt.Errorf("%d probes were sent", n-before)
			}
			return nil
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"a", "b"}, open: []string{"a>b:80", "b>a:80"}}
			under(s)
			r := driving(t, s)
			defer r.end()
			if err := never(r, s); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var wg sync.WaitGroup
			for _, p := range [][2]string{{"a", "b"}, {"b", "a"}} {
				wg.Go(func() {
					if res, err := r.probe(t.Context(), p[0], p[1], 80, "tcp"); err != nil || res.Outcome != agent.Success {
						t.Errorf("%s: then %s to %s: %+v %v", name, p[0], p[1], res, err)
					}
				})
			}
			wg.Wait()
		})
	}
}

// When the tunnel never comes up, the order changes nothing: each path was
// tried once, and is UNKNOWN because the target's filter admits the source.
func TestATunnelThatNeverComesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scripted{nodes: []string{"a", "b"}}
		tests, open := everyWay("a", "b")
		s.open = open
		for _, p := range []string{"a>b:80", "b>a:80"} { // nor is an open path ever a proven deny
			tests = append(tests, plannedTest(p+" denied", p, suite.Deny))
		}
		under(s).dead = true
		cfg := s.config()
		cfg.Matrix = nil
		run := execute(t, cfg, tests...)
		for _, tr := range run.Tests {
			if h := tr.Pairs[0].Halves[0]; tr.Result != Unknown || h.Cause != "filter-may-admit" {
				t.Errorf("%s is %s, %q (%s)", tr.Name, tr.Result, h.Cause, h.Reason)
			}
		}
		if n := len(s.probes()); n != len(tests) {
			t.Errorf("%d probes for %d tests", n, len(tests))
		}
	})
}

// Going first, or waiting for a turn, is no evidence: a deny still needs its
// probe blocked, a filter that doesn't admit it and a live control (0026,
// 0049).
func TestGoingFirstProvesNothing(t *testing.T) {
	const denied, back = "laptop>db:5432", "db>laptop:80"
	for name, c := range map[string]struct {
		open  []string
		dead  bool // db answers nobody on 5432, itself included
		want  Result
		cause string
	}{
		"with a live control": {[]string{back, "dns>db:5432"}, false, Pass, ""},
		"with a dead one":     {[]string{back, "dns>db:5432"}, true, Unknown, "control-dead"},
		"when it's open":      {[]string{back, "dns>db:5432", denied}, false, Fail, ""},
	} {
		for _, first := range []string{denied, back} {
			synctest.Test(t, func(t *testing.T) {
				s := &scripted{nodes: []string{"db", "dns", "laptop"}, open: c.open}
				w := under(s)
				script := s.reply
				s.reply = func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult {
					res := script(from, to, spec)
					switch {
					case c.dead && to == "db":
						time.Sleep(DefaultProbeTimeout)
						return &agent.ProbeResult{Outcome: agent.Timeout, Detail: "i/o timeout"}
					case from == "db" && to == "laptop":
						time.Sleep(500 * time.Millisecond) // so what waits for it does wait
					}
					return res
				}
				r := driving(t, s)
				defer r.end()
				start := time.Now()
				var wg sync.WaitGroup
				got := map[string]*PairResult{denied: {}, back: {}}
				order := []string{denied, back}
				if first == back {
					slices.Reverse(order)
				}
				for _, p := range order {
					pt := plannedTest(p, p, map[string]string{denied: suite.Deny, back: suite.Allow}[p])
					wg.Go(func() { *got[p] = r.pair(t.Context(), pt, pt.Pairs[0]) })
					synctest.Wait()
				}
				wg.Wait()
				d, b := got[denied], got[back]
				if d.Result != c.want || d.Halves[0].Cause != c.cause {
					t.Errorf("%s, %s first: the deny is %s, %q (%s), want %s, %q", name, first, d.Result, d.Halves[0].Cause, d.Reason, c.want, c.cause)
				}
				if ctl := d.Halves[0].Control; c.want == Pass && (ctl == nil || !ctl.Alive || ctl.From != "dns") {
					t.Errorf("%s, %s first: control %+v, want dns, alive", name, first, ctl)
				}
				if b.Result != Pass {
					t.Errorf("%s, %s first: the way back is %s (%s)", name, first, b.Result, b.Reason)
				}
				if at := w.leftAt(t, start, first+"/tcp"); at != 0 {
					t.Errorf("%s: %s left after %s, and was to go first", name, first, at)
				}
				if at := w.leftAt(t, start, order[1]+"/tcp"); at == 0 {
					t.Errorf("%s: %s didn't wait", name, order[1])
				}
			})
		}
	}
}

// A node that stopped answering holds what goes to it for a second, not for
// the 13 its own probe gets.
func TestASilentNodeHoldsTheOtherEndBriefly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scripted{nodes: []string{"a", "b"}, open: []string{"a>b:80", "b>a:80"}}
		w := under(s)
		r := driving(t, s)
		defer r.end()
		s.stop("a")
		start := time.Now()
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := r.probe(t.Context(), "a", "b", 80, "tcp"); err == nil || time.Since(start) != DefaultProbeTimeout+answerWait {
				t.Errorf("the silent node's own probe: %v after %s", err, time.Since(start))
			}
		})
		synctest.Wait()
		wg.Go(func() {
			if res, err := r.probe(t.Context(), "b", "a", 80, "tcp"); err != nil || res.Outcome != agent.Success {
				t.Errorf("the other end: %+v %v", res, err)
			}
		})
		wg.Wait()
		if at := w.leftAt(t, start, "b>a:80/tcp"); at != headStart {
			t.Errorf("the other end sent after %s, want %s", at, headStart)
		}
	})
}
