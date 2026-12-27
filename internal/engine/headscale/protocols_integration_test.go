//go:build integration

package headscale

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// What a UDP or ICMP result rests on, and was first read in Tailscale's
// source, checked with real traffic (0049).

// A ping follows any rule: opening one TCP port from laptop to server lets
// laptop ping server. It doesn't open the way back.
func TestPingFollowsAnyRule(t *testing.T) {
	l := start(t, startupPolicy, startupPlan)
	laptop := l.nodes["laptop"].IPv4
	// The only rule there from laptop is TCP 80.
	open := 0
	other := func(d engine.DstPort) bool { return d.Ports != engine.PortRange{First: 80, Last: 80} }
	for _, r := range l.filter("server").Rules {
		if !r.SrcAdmits(laptop) {
			continue
		}
		open++
		if !slices.Equal(r.IPProto, []int{6}) || len(r.DstPorts) == 0 || slices.ContainsFunc(r.DstPorts, other) {
			t.Errorf("server's filter admits laptop by %+v, want TCP 80 only", r)
		}
	}
	if open != 1 {
		t.Errorf("server's filter has %d rules for laptop, want 1", open)
	}
	if r := l.probeOver("icmp", "laptop", "server", 0); r.Outcome != agent.Success || r.Peer != "" {
		t.Errorf("laptop pings server: %+v, want an answer that names no one", r)
	}
	if r := l.probeOver("icmp", "server", "laptop", 0); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("server pings laptop: %+v, want silence after three", r)
	}
	// laptop answers pings: its own do arrive.
	if r := l.probeOver("icmp", "laptop", "laptop", 0); r.Outcome != agent.Success {
		t.Errorf("positive control, laptop pings itself: %+v", r)
	}
}

// Tailscale's filter remembers a UDP flow it let through, and keeps it when
// the policy changes. So a source port used before the change still gets in
// after it, and a probe never uses one twice.
func TestAUDPProbeNeverRidesAnOldFlow(t *testing.T) {
	const policy = `{
		"groups": {"group:eng": ["alice@example.com"]},
		"tagOwners": {"tag:prod": ["autogroup:admin"], "tag:db": ["autogroup:admin"]},
		"grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80", "udp:53"]}],
	}`
	l := start(t, policy, startupPlan)
	l.listenOn("server", agent.Listener{Proto: "tcp", Port: 80}, agent.Listener{Proto: "udp", Port: 53})
	// ask sends what a probe does, from one fixed source port, and returns
	// what came back.
	ask := func() string {
		t.Helper()
		var out strings.Builder
		_, err := l.sb.Exec(context.Background(), l.nodes["laptop"].Sandbox, sandbox.ExecSpec{
			Cmd:    []string{"sh", "-c", "echo 'tailsuite-probe 00112233445566778899aabbccddeeff' | nc -u -w 2 -p 20053 " + l.nodes["server"].IPv4.String() + " 53"},
			Stdout: &out, Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	const named = "tailsuite-agent server"
	if r := l.probeOver("udp", "laptop", "server", 53); r.Outcome != agent.Success || r.Peer != "server" {
		t.Fatalf("laptop → server:53/udp, allowed: %+v", r)
	}
	if out := ask(); !strings.Contains(out, named) {
		t.Fatalf("from a fixed port, allowed: %q", out)
	}

	// The same lab, and a policy without the UDP rule. laptop and server are
	// still peers.
	applied, _ := l.Applied()
	without := strings.Replace(string(applied), `"udp:53"`, `"tcp:81"`, 1)
	if without == string(applied) {
		t.Fatalf("no udp:53 in %s", applied)
	}
	if err := l.SetPolicy(context.Background(), []byte(without)); err != nil {
		t.Fatal(err)
	}
	l.waitFilter("server", func(f engine.Filter) bool {
		return slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasPort(81) }) &&
			!slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool {
				return r.SrcAdmits(l.nodes["laptop"].IPv4) && slices.Contains(r.IPProto, 17)
			})
	})
	if out := ask(); !strings.Contains(out, named) {
		t.Errorf("the old flow is gone after a policy change (%q), so this test can't show what a reused port would do", out)
	}
	if r := l.probeOver("udp", "laptop", "server", 53); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("laptop → server:53/udp, denied: %+v, want silence after three", r)
	}
	// Both are up, and still peers.
	if r := l.probeOver("udp", "server", "server", 53); r.Outcome != agent.Success {
		t.Errorf("positive control, server asks itself: %+v", r)
	}
	if r := l.probe("laptop", "server", 80); r.Outcome != agent.Success {
		t.Errorf("positive control, laptop → server:80: %+v", r)
	}
}
