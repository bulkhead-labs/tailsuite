package runner

import (
	"context"
	"sync"
	"time"
)

const (
	// tunnelLasts is how long after a probe between two devices the tunnel it
	// used is taken to be up. WireGuard ends a session 180 seconds after its
	// handshake, and renews one in use from 120, so a probe leaves at least 60.
	tunnelLasts = 30 * time.Second
	// headStart is many times what a handshake takes when one end starts it
	// alone: one round trip.
	headStart = time.Second
)

// tunnel is what a run knows of the WireGuard tunnel between two devices.
type tunnel struct {
	last  time.Time     // when the last probe between them began, or zero: see oneEndFirst
	first string        // the device whose probe has the head start
	clear chan struct{} // closed once the other device may send
}

// oneEndFirst waits until a probe may go from one device to another, and
// returns what to call once it's over, saying whether it was sent. When ctx ends
// first, it isn't the probe's turn, and it mustn't be sent.
//
// Two devices that both send while the tunnel between them is down each start a
// handshake. Neither finishes, and a probe gives up before they try again, so
// an allowed path reads UNKNOWN (#155). So when the tunnel may be down, the
// first probe has a head start: what goes the other way waits until it's over,
// or for headStart. By then the tunnel is up, whether or not the policy let the
// probe in. What goes the same way shares its handshake, and never waits.
//
// A first probe that wasn't sent brought nothing up, so the next one to ask has a
// head start again. That's what keeps a phase that ran out of time from telling
// the next one that a tunnel is up. One that was already waiting has none, and
// can still collide.
//
// It's only an order. No probe is added or repeated, and what proves a path is
// the same (0062). When what it remembers is wrong, two devices may send at
// once, and the path is UNKNOWN, as it is without it.
func (r *runner) oneEndFirst(ctx context.Context, from, to string) (over func(sent bool)) {
	if from == to {
		return func(bool) {} // a device's probe to itself uses no tunnel
	}
	pair, now := [2]string{min(from, to), max(from, to)}, time.Now()
	r.mu.Lock()
	t := r.tunnels[pair]
	if t == nil || now.Sub(t.last) > tunnelLasts {
		t = &tunnel{last: now, first: from, clear: make(chan struct{})}
		r.tunnels[pair] = t
		r.mu.Unlock()
		release := sync.OnceFunc(func() { close(t.clear) })
		timer := time.AfterFunc(headStart, release)
		return func(sent bool) {
			if !sent {
				r.mu.Lock()
				t.last = time.Time{}
				r.mu.Unlock()
			}
			timer.Stop()
			release()
		}
	}
	t.last = now
	r.mu.Unlock()
	if from != t.first {
		select {
		case <-t.clear:
		case <-ctx.Done(): // so it won't be sent: see probe
		}
	}
	return func(bool) {}
}
