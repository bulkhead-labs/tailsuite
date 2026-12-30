//go:build integration

package headscale

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// lanSandbox adds LANs to a lab, as the engine itself will (#233), and a way out
// to each of its devices, as those of the Tailscale engine have one: a default
// route. Here it ends in a sink, which counts what arrives and drops it.
type lanSandbox struct {
	sandbox.Sandbox
	plan    []engine.LAN
	lans    *engine.LANs
	devices []sandbox.Node
}

// onPurpose is where the test sends a packet to see that the sinks count it.
const onPurpose = "203.0.113.9"

// sinkCounts are what the sinks count: the addresses the test sends to, and the
// tailnet's. The rest is dropped uncounted, since a tailscaled that has a way
// out looks up names there as soon as it starts.
var sinkCounts = []string{"10.20.0.0/16", "10.21.0.0/16", "10.99.0.1", "100.64.0.0/10", onPurpose}

// withSink runs a device's command with the default route there from the start,
// as Docker's own would be: one that comes while a node joins makes it join
// again, with a used key.
//
// The sink is the far end of a cable inside the device, so nothing can get out,
// whatever the guard does. A sink in another container on the lab's internal
// network would see nothing: Docker drops a packet to any other network there,
// also between two containers on one bridge.
func withSink(command []string) []string {
	script := `set -e
ip link add out0 type veth peer name out1
ip link set out0 up
ip link set out1 up
ip neigh add 198.18.0.1 lladdr "$(cat /sys/class/net/out1/address)" dev out0 nud permanent
ip route add default via 198.18.0.1 dev out0 onlink
`
	for _, r := range sinkCounts {
		script += "iptables -t mangle -A PREROUTING -i out1 -d " + r + " -j DROP\n"
	}
	script += "iptables -t mangle -A PREROUTING -i out1 -j DROP\n"
	return append([]string{"sh", "-c", script + `exec "$@"`, "sh"}, command...)
}

func (s *lanSandbox) CreateNetwork(ctx context.Context, spec sandbox.NetworkSpec) (sandbox.Network, error) {
	lans, err := engine.StartLANs(ctx, s.Sandbox, s.plan, TailscaleImage, agentBinary)
	if err != nil {
		return sandbox.Network{}, err
	}
	s.lans = lans
	return s.Sandbox.CreateNetwork(ctx, spec)
}

func (s *lanSandbox) StartNode(ctx context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	if spec.Role == sandbox.RoleService {
		return s.Sandbox.StartNode(ctx, spec)
	}
	spec.Entrypoint = withSink(spec.Entrypoint)
	n, err := s.Sandbox.StartNode(ctx, s.lans.Join(spec))
	if err != nil {
		return sandbox.Node{}, err
	}
	s.devices = append(s.devices, n)
	return n, engine.Guard(ctx, s.Sandbox, n, s.plan)
}

func (s *lanSandbox) exec(ctx context.Context, n sandbox.Node, script string) (string, error) {
	var out strings.Builder
	code, err := s.Exec(ctx, n, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err == nil && code != 0 {
		err = fmt.Errorf("%s: %q exited %d: %s", n.Name, script, code, out.String())
	}
	return out.String(), err
}

// counted is what each device's sink got for each of sinkCounts, in packets.
func (s *lanSandbox) counted(t *testing.T) string {
	t.Helper()
	var all []string
	for _, n := range s.devices {
		out, err := s.exec(context.Background(), n, "iptables -t mangle -L PREROUTING -v -x -n | awk '/DROP/ && /out1/ {print $1}'")
		if err != nil {
			t.Fatal(err)
		}
		counts := strings.Fields(out)
		if len(counts) != len(sinkCounts)+1 {
			t.Fatalf("%s's sink: %q", n.Name, out)
		}
		all = append(all, n.Name+" "+strings.Join(counts[:len(sinkCounts)], "/"))
	}
	return strings.Join(all, ", ")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("still not after 30 s: %s", what)
		}
	}
}

// Nothing in a lab with LANs goes past them, on nodes that have a way out.
func TestNothingGoesPastTheLAN(t *testing.T) {
	ctx := context.Background()
	base, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := base.Teardown(ctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
		_ = base.Close()
	})

	// office-router has two LANs, and a route wider than both. annex-router's
	// route is wider still, and has office-router's LANs in it.
	lan := func(name, router, r, machine, ip string) model.LAN {
		return model.LAN{Name: name, Range: netip.MustParsePrefix(r), Router: router, Machines: []model.Machine{{Name: machine, IP: netip.MustParseAddr(ip)}}}
	}
	plan, err := engine.PlanLANs([]model.LAN{
		lan("annex", "annex-router", "10.21.0.0/24", "camera", "10.21.0.15"),
		lan("office", "office-router", "10.20.0.0/24", "printer", "10.20.0.15"),
		lan("workshop", "office-router", "10.20.8.0/24", "lathe", "10.20.8.15"),
	}, sandbox.HostAddrs{})
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]string{"office-router": "10.20.0.0/16", "annex-router": "10.0.0.0/8"}
	sb := &lanSandbox{Sandbox: base, plan: plan}
	lab := &testLab{Lab: &Lab{sb: sb, wait: DefaultWait}, t: t, nodes: map[string]engine.Node{}}
	if err := lab.start(ctx, engine.LabPlan{Devices: []engine.PlanDevice{
		{Name: "laptop", User: "alice@example.com"},
		{Name: "office-router", Tags: []string{"tag:router"}},
		{Name: "annex-router", Tags: []string{"tag:router"}},
	}}, agentBinary); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	out, err := lab.headscale(ctx, nil, "nodes", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var listed []struct {
		ID   json.Number `json:"id"`
		Name string      `json:"given_name"`
	}
	if err := json.Unmarshal(out, &listed); err != nil {
		t.Fatal(err)
	}
	for _, n := range listed {
		ids[n.Name] = n.ID.String()
	}
	for _, n := range lab.Nodes() {
		lab.nodes[n.Name] = n
		if _, err := lab.run(ctx, n.Sandbox, nil, "tailscale", "set", "--accept-routes=true", "--advertise-routes="+routes[n.Name]); err != nil {
			t.Fatal(err)
		}
		if r := routes[n.Name]; r != "" {
			eventually(t, "headscale turns on the route of "+n.Name, func() bool {
				out, err := lab.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", ids[n.Name], "--routes", r, "-o", "json")
				return err == nil && strings.Contains(string(out), r)
			})
		}
	}
	if _, err := lab.Apply(ctx, []byte(`{
		"tagOwners": {"tag:router": ["alice@example.com"]},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
	}`)); err != nil {
		t.Fatal(err)
	}
	laptop, office, annex := lab.nodes["laptop"].Sandbox, lab.nodes["office-router"].Sandbox, lab.nodes["annex-router"].Sandbox
	leavesBy := func(n sandbox.Node, to string) string {
		out, _ := sb.exec(ctx, n, "ip route get "+to)
		f := strings.Fields(out)
		if i := slices.Index(f, "dev"); i >= 0 {
			return f[i+1]
		}
		return out
	}
	eventually(t, "every route is in the kernels", func() bool {
		return leavesBy(laptop, "10.20.0.15") == engine.TailnetInterface && leavesBy(laptop, "10.99.0.1") == engine.TailnetInterface &&
			leavesBy(office, "10.99.0.1") == engine.TailnetInterface && leavesBy(annex, "10.20.0.15") == engine.TailnetInterface
	})

	// The sinks work: each counts one packet sent there on purpose. Until then
	// there was none, though the devices have been running and joining.
	const none, onlyOurs = "laptop 0/0/0/0/0, office-router 0/0/0/0/0, annex-router 0/0/0/0/0", "laptop 0/0/0/0/1, office-router 0/0/0/0/1, annex-router 0/0/0/0/1"
	if got := sb.counted(t); got != none {
		t.Errorf("before anything was sent there, the sinks counted %s (for %v)", got, sinkCounts)
	}
	for _, n := range sb.devices {
		if out, err := sb.exec(ctx, n, "ping -c 1 -W 1 "+onPurpose); err == nil || !strings.Contains(out, "1 packets transmitted, 0 ") {
			t.Fatalf("%s to %s: %v: %s", n.Name, onPurpose, err, out)
		}
	}
	if got := sb.counted(t); got != onlyOurs {
		t.Fatalf("after one packet from each device, sent there on purpose, the sinks counted %s (for %v)", got, sinkCounts)
	}

	for _, n := range []sandbox.Node{laptop, office, annex} {
		if err := engine.CheckGuard(ctx, base, n, plan); err != nil {
			t.Error(err)
		}
	}

	// Each machine answers by name, through its router, so the guard doesn't
	// just stop everything.
	for _, m := range sb.lans.Machines() {
		lab.nodes[m.Name] = engine.Node{Name: m.Name, Sandbox: m}
		lab.listenOn(m.Name, agent.Listener{Proto: "tcp", Port: 9100}, agent.Listener{Proto: "udp", Port: 9100})
	}
	probe := func(from, to, proto string) agent.ProbeResult {
		t.Helper()
		spec := agent.ProbeSpec{Proto: proto, Host: to, Port: 9100, Via: engine.TailnetInterface, Timeout: agent.Duration(3 * time.Second)}
		if proto == "icmp" {
			spec.Port = 0
		}
		r, err := lab.session(from).Probe(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, l := range plan {
		m := l.Machines[0]
		for _, proto := range []string{"tcp", "udp", "icmp"} {
			if r := probe("laptop", m.IP.String(), proto); r.Outcome != agent.Success || proto != "icmp" && r.Peer != m.Name {
				t.Errorf("laptop → %s over %s: %+v", m.Name, proto, r)
			}
		}
	}

	// office-router has annex-router's wider route too, and still keeps what it
	// sends to its own LAN out of the tunnel.
	if out, err := sb.exec(ctx, office, "ping -c 1 -W 2 10.20.0.15"); err != nil {
		t.Error(err, out)
	}

	// Past the LANs, inside each router's route.
	for _, to := range []string{"10.20.9.9", "10.99.0.1"} {
		for _, proto := range []string{"tcp", "udp", "icmp"} {
			if r := probe("laptop", to, proto); r.Outcome == agent.Success {
				t.Errorf("laptop → %s over %s: %+v", to, proto, r)
			}
		}
	}

	// tailscaled looks for a direct path to every address of a peer. The
	// router's address on its LAN is one, so there's something to stop.
	netmap, err := lab.run(ctx, laptop, nil, "tailscale", "debug", "netmap")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range plan {
		if !strings.Contains(string(netmap), `"`+l.RouterIP.String()+":") {
			t.Errorf("laptop's client doesn't know %s's address on %s", l.Router, l.Name)
		}
	}
	for _, r := range []string{"office-router", "annex-router"} {
		if _, err := lab.run(ctx, laptop, nil, "tailscale", "ping", "--c=3", "--until-direct=false", lab.nodes[r].IPv4.String()); err != nil {
			t.Error(err)
		}
	}
	if got := sb.counted(t); got != onlyOurs {
		t.Errorf("the sinks counted %s (for %v); want only what was sent there on purpose", got, sinkCounts)
	}

	// A machine answers after the device has left the tailnet. The router no
	// longer has a route through the tunnel for the answer.
	if _, err := sb.exec(ctx, office, "iptables -t mangle -I PREROUTING ! -i out1 -p udp --sport 9999"); err != nil {
		t.Fatal(err)
	}
	printer := lab.nodes["printer"].Sandbox
	heard := make(chan string, 1)
	go func() {
		out, _ := sb.exec(ctx, printer, "(until [ -e /tmp/answer ]; do sleep 0.1; done; echo late; sleep 1; pkill -x nc) | nc -lu -p 9999 || true")
		heard <- out
	}()
	eventually(t, "printer listens", func() bool {
		out, err := sb.exec(ctx, printer, "netstat -lnu")
		return err == nil && strings.Contains(out, ":9999")
	})
	if _, err := sb.exec(ctx, laptop, "echo early | nc -u -w 1 10.20.0.15 9999"); err != nil {
		t.Fatal(err)
	}
	addr := lab.nodes["laptop"].IPv4.String()
	if got := leavesBy(office, addr); got != engine.TailnetInterface {
		t.Fatalf("office-router sends to laptop through %s before it leaves", got)
	}
	if _, err := lab.headscale(ctx, nil, "nodes", "delete", "--identifier", ids["laptop"], "--force"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "office-router has no route to laptop", func() bool { return leavesBy(office, addr) != engine.TailnetInterface })
	if _, err := sb.exec(ctx, printer, "touch /tmp/answer"); err != nil {
		t.Fatal(err)
	}
	if out := <-heard; !strings.Contains(out, "early") {
		t.Fatalf("printer heard %q", out)
	}
	late, err := sb.exec(ctx, office, "iptables -t mangle -L PREROUTING -v -x -n | awk '/spt:9999/ {print $1}'")
	if err != nil || strings.TrimSpace(late) != "1" {
		t.Fatalf("office-router got %q answers from printer (%v), want 1", late, err)
	}
	if got := sb.counted(t); got != onlyOurs {
		t.Errorf("after a late answer, the sinks counted %s (for %v); want only what was sent there on purpose", got, sinkCounts)
	}
}
