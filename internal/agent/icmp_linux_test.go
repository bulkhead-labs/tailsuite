package agent

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// mayPing says whether this process may open a ping socket, by the same
// setting the kernel goes by.
func mayPing(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/ping_group_range")
	if err != nil {
		t.Fatal(err)
	}
	var first, last int
	if _, err := fmt.Sscan(string(b), &first, &last); err != nil {
		t.Fatal(err)
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(append(groups, os.Getegid()), func(g int) bool { return first <= g && g <= last })
}

// The kernel answers a ping to this machine itself. Where it doesn't let
// the agent ping, that's an error that says which setting to change, never
// a timeout: nothing was sent.
func TestPingProbe(t *testing.T) {
	ctx := context.Background()
	c := session(t, newAgent(t, "server"))
	for _, via := range []string{"", "lo"} {
		res, err := c.Probe(ctx, ProbeSpec{Proto: ProtoICMP, Host: "127.0.0.1", Via: via})
		if err != nil {
			t.Fatal(err)
		}
		if !mayPing(t) {
			if res.Outcome != Error || res.Sent != 0 || !strings.Contains(res.Detail, "net.ipv4.ping_group_range") {
				t.Errorf("via %q, not allowed to ping: %+v; want an error naming net.ipv4.ping_group_range", via, res)
			}
			continue
		}
		if res.Outcome != Success || res.Peer != "" || res.Sent != 1 || res.Connected || res.Total <= 0 {
			t.Errorf("via %q: %+v; want success after one ping, naming no peer", via, res)
		}
	}
	for _, addr := range ownAddresses(t) {
		if res, err := c.Probe(ctx, ProbeSpec{Proto: ProtoICMP, Host: addr, Via: "lo"}); err != nil || res.Outcome != Error || !res.NoRoute || res.Sent != 0 {
			t.Errorf("%s through lo = %+v, %v; want no route, and nothing sent", addr, res, err)
		}
	}
}
