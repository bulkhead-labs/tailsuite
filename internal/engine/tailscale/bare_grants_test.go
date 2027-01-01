//go:build tailscale

package tailscale

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// TestBareGrantsCompiledFilter is research 0006's run 5 / decision 0021's
// nightly check: on a throwaway tailnet, two pinned-image tagged nodes
// prove a positive control (TCP 8080 allowed between tags, TCP 8081
// denied), then the bare {"grants": []} policy with no acls is set directly
// through the API (no marker), the receiving node's compiled filter becomes
// empty within a bounded wait, and 8080 is closed. The throwaway tailnet
// and containers are always torn down. It needs TAILSCALE_OAUTH_CLIENT_ID/
// SECRET and Docker; run it with -tags tailscale. Logs never print
// credentials or auth keys.
//
// It also checks on Tailscale what a UDP or ICMP result rests on (0049): a
// UDP port is its own, a denied datagram is dropped in silence, and a ping
// follows any rule, one way only.
func TestBareGrantsCompiledFilter(t *testing.T) {
	creds := orgCreds(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	agentBinary := buildAgent(t)
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := sb.Teardown(tctx); err != nil {
			t.Errorf("sandbox teardown: %v", err)
		}
		_ = sb.Close()
	})

	org, err := NewOrgAPI(DefaultBaseURL, nil, creds)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := org.CreateTailnet(ctx, "tailsuite-"+sb.RunID())
	if err != nil {
		t.Fatal(err)
	}
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := client.DeleteTailnet(tctx); err != nil && !IsNotFound(err) {
			t.Errorf("deleting throwaway tailnet: %v", err)
		}
	})

	const (
		tagA = "tag:spike-a"
		tagB = "tag:spike-b"
	)
	bootstrap := []byte(`{"tagOwners":{"` + tagA + `":[],"` + tagB + `":[]},"acls":[]}`)
	if err := client.SetPolicy(ctx, bootstrap); err != nil {
		t.Fatal(err)
	}
	net, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "tailnet", Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	type nodeState struct {
		name string
		node sandbox.Node
		tag  string
		ip   string
	}
	nodes := []*nodeState{
		{name: "spike-a", tag: tagA},
		{name: "spike-b", tag: tagB},
	}
	for _, n := range nodes {
		sn, err := sb.StartNode(ctx, sandbox.NodeSpec{
			Name:       n.name,
			Image:      TailscaleImage,
			Networks:   []sandbox.Network{net},
			Entrypoint: tailscaledEntrypoint(engine.PlanDevice{Name: n.name}),
			Files:      []sandbox.File{control.AgentFile(agentBinary)},
		})
		if err != nil {
			t.Fatal(err)
		}
		n.node = sn
		key, err := client.CreateAuthKey(ctx, AuthKeyRequest{Tags: []string{n.tag}, Expiry: 15 * time.Minute, Description: "tailsuite bare-grants check"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := execInNode(ctx, sb, n.node, []byte(key), joinArgs(engine.PlanDevice{Name: n.name}, false)...); err != nil {
			t.Fatal(err)
		}
		if err := sandbox.CheckKernelTUN(ctx, sb, n.node, "tailscale0"); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range nodes {
		nm, err := waitFor(ctx, hasIPv4, 30*time.Second, func(ctx context.Context) (engine.Netmap, error) {
			return nodeNetmap(ctx, sb, n.node)
		})
		if err != nil {
			t.Fatalf("node %s: %v", n.name, err)
		}
		n.ip = nm.Self[slices.IndexFunc(nm.Self, netip.Addr.Is4)].String()
	}
	nodesByName := map[string]*nodeState{}
	for _, n := range nodes {
		nodesByName[n.name] = n
	}
	a, b := nodesByName["spike-a"], nodesByName["spike-b"]

	session := func(n *nodeState) *control.Session {
		s, err := control.Start(ctx, sb, n.node)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	sa, sbctl := session(a), session(b)
	if _, _, err := sbctl.SetListeners(ctx, []agent.Listener{
		{Proto: "tcp", Port: 8080},
		{Proto: "tcp", Port: 8081},
		{Proto: "udp", Port: 8080},
		{Proto: "udp", Port: 8082},
	}); err != nil {
		t.Fatal(err)
	}

	// Positive control policy: tagA may reach tagB on TCP 8080 and UDP 8082
	// only.
	positive := []byte(`{"tagOwners":{"` + tagA + `":[],"` + tagB + `":[]},"grants":[{"src":["` + tagA + `"],"dst":["` + tagB + `"],"ip":["tcp:8080","udp:8082"]}]}`)
	if err := client.SetPolicy(ctx, positive); err != nil {
		t.Fatal(err)
	}
	filterOf := func(n *nodeState) func(context.Context) (engine.Filter, error) {
		return func(ctx context.Context) (engine.Filter, error) { return compiledFilter(ctx, sb, n.node) }
	}
	probe := func(proto string, port int) func(context.Context) (agent.ProbeResult, error) {
		return func(ctx context.Context) (agent.ProbeResult, error) {
			return probeOver(ctx, proto, sa, b.ip, port), nil
		}
	}
	if _, err := waitFor(ctx, spikeRules, 30*time.Second, filterOf(b)); err != nil {
		t.Fatalf("positive control, %s's filter: %v", b.name, err)
	}
	// Wait bounded for the positive control to reach real traffic.
	if _, err := waitFor(ctx, answered, 30*time.Second, probe("tcp", 8080)); err != nil {
		t.Fatalf("positive control %s -> %s:8080: %v", a.name, b.name, err)
	}
	if r := probeOver(ctx, "tcp", sa, b.ip, 8081); !blocked(r) {
		t.Fatalf("positive control deny %s -> %s:8081 = %+v, want blocked (timeout or no route)", a.name, b.name, r)
	}
	// 8082 is open over UDP, and spike-b says who it is.
	if r := probeOver(ctx, "udp", sa, b.ip, 8082); r.Outcome != agent.Success || r.Peer != b.name {
		t.Errorf("%s -> %s:8082/udp, allowed: %+v", a.name, b.name, r)
	}
	// 8080 is open over TCP only. Its UDP service is up, as spike-b's own
	// probe shows, so the silence is the filter's.
	if r := probeOver(ctx, "udp", sa, b.ip, 8080); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("%s -> %s:8080/udp, denied: %+v, want silence after three", a.name, b.name, r)
	}
	if r := probeOver(ctx, "udp", sbctl, b.ip, 8080); r.Outcome != agent.Success || r.Peer != b.name {
		t.Errorf("positive control, %s asks itself on 8080/udp: %+v", b.name, r)
	}
	// The rule says nothing about pings, and lets one through, one way.
	if r := probeOver(ctx, "icmp", sa, b.ip, 0); r.Outcome != agent.Success {
		t.Errorf("%s pings %s: %+v, want an answer", a.name, b.name, r)
	}
	if r := probeOver(ctx, "icmp", sbctl, a.ip, 0); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("%s pings %s: %+v, want silence after three", b.name, a.name, r)
	}
	if r := probeOver(ctx, "icmp", sa, a.ip, 0); r.Outcome != agent.Success {
		t.Errorf("positive control, %s pings itself: %+v", a.name, r)
	}

	// The bare shape, set directly through the API with no readiness marker.
	if err := client.SetPolicy(ctx, []byte(`{"grants": []}`)); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if _, err := waitFor(ctx, noRules, 30*time.Second, filterOf(n)); err != nil {
			t.Fatalf("%s's filter after bare grants: %v", n.name, err)
		}
	}
	// What was open must now be closed. With no rule, the nodes may no
	// longer be peers, so accept a timeout or no route, and nothing else.
	for _, was := range []struct {
		proto string
		port  int
	}{{"tcp", 8080}, {"udp", 8082}, {"icmp", 0}} {
		if _, err := waitFor(ctx, closed, 15*time.Second, probe(was.proto, was.port)); err != nil {
			t.Fatalf("%s %d after bare grants: %v", was.proto, was.port, err)
		}
		// spike-b is still up, so what closed is the way to it.
		if r := probeOver(ctx, was.proto, sbctl, b.ip, was.port); r.Outcome != agent.Success {
			t.Errorf("positive control, %s to itself over %s %d after bare grants: %+v", b.name, was.proto, was.port, r)
		}
	}
}

func execInNode(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, stdin []byte, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	spec := sandbox.ExecSpec{Cmd: args, Stdout: &stdout, Stderr: &stderr}
	if stdin != nil {
		spec.Stdin = bytes.NewReader(stdin)
	}
	code, err := sb.Exec(ctx, node, spec)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("%s exited %d: %s", args[0], code, redact(strings.TrimSpace(stderr.String())))
	}
	return stdout.Bytes(), nil
}

func nodeNetmap(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) (engine.Netmap, error) {
	out, err := execInNode(ctx, sb, node, nil, "tailscale", "debug", "netmap")
	if err != nil {
		return engine.Netmap{}, err
	}
	return engine.ParseNetmap(out)
}

func compiledFilter(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) (engine.Filter, error) {
	nm, err := nodeNetmap(ctx, sb, node)
	if err != nil {
		return engine.Filter{}, err
	}
	return nm.Filter, nil
}

// probeOver sends one probe, through the tailnet or not at all, as the runner
// does. The lab's own network has a way out to the internet.
func probeOver(ctx context.Context, proto string, s *control.Session, host string, port int) agent.ProbeResult {
	r, err := s.Probe(ctx, agent.ProbeSpec{Proto: proto, Host: host, Port: port, Via: engine.TailnetInterface, Timeout: agent.Duration(3 * time.Second)})
	if err != nil {
		return agent.ProbeResult{Outcome: agent.Error, Detail: err.Error()}
	}
	return r
}
