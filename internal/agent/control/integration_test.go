//go:build integration

// Integration tests for the node agent in real lab nodes:
//
//	go test -tags integration ./internal/agent/control/
//
// They build the agent for Linux, so they need the Go toolchain and Docker.
// The probes run between nodes on an internal lab network; nothing leaves
// the lab.
package control

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// The official Tailscale image: Alpine, with iptables and tailscaled.
// Pinned as in the sandbox's tests.
const nodeImage = "tailscale/tailscale:v1.102.5@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065"

var agentBinary []byte

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "tailsuite-agent-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out := filepath.Join(dir, "tailsuite-agent")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "github.com/bulkhead-labs/tailsuite/cmd/tailsuite-agent") //nolint:gosec,noctx // G204: out is this test's own temporary file; the build has no deadline to honour
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building the agent:", err)
		os.Exit(1)
	}
	agentBinary, err = os.ReadFile(out)
	_ = os.RemoveAll(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

type lab struct {
	sb  *docker.Sandbox
	lan sandbox.Network
}

func newLab(t *testing.T) *lab {
	t.Helper()
	ctx := context.Background()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := sb.Teardown(ctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
		_ = sb.Close()
	})
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	return &lab{sb: sb, lan: lan}
}

// node starts a tailnet node (it has NET_ADMIN, for iptables) with the
// agent as its entrypoint, running command under it, if any.
func (l *lab) node(t *testing.T, name string, command ...string) sandbox.Node {
	t.Helper()
	n, err := l.sb.StartNode(context.Background(), sandbox.NodeSpec{
		Name:       name,
		Image:      nodeImage,
		Networks:   []sandbox.Network{l.lan},
		Entrypoint: Entrypoint(name, command...),
		Files:      []sandbox.File{AgentFile(agentBinary)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// session opens a session, as one tailsuite process would.
func (l *lab) session(t *testing.T, n sandbox.Node) *Session {
	t.Helper()
	s, err := Start(context.Background(), l.sb, n)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// sh runs a script in a node, and returns what it printed.
func (l *lab) sh(t *testing.T, n sandbox.Node, script string) string {
	t.Helper()
	var out strings.Builder
	code, err := l.sb.Exec(context.Background(), n, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil || code != 0 {
		t.Fatalf("%s in %s: code %d, %v: %s", script, n.Name, code, err, out.String())
	}
	return out.String()
}

// lanInterface is the lab network's interface in every node.
const lanInterface = "eth0"

func lanAddr(n sandbox.Node) string { return n.Addrs["lan"].String() }

func TestProbesBetweenNodes(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	a := l.session(t, l.node(t, "laptop"))
	serverNode := l.node(t, "server")
	b := l.session(t, serverNode)

	if _, _, err := b.SetListeners(ctx, []agent.Listener{
		{Proto: agent.ProtoTCP, Port: 5432},
		{Proto: agent.ProtoHTTP, Port: 80},
		{Proto: agent.ProtoTCP, Port: 8081},
		{Proto: agent.ProtoUDP, Port: 80},
		{Proto: agent.ProtoUDP, Port: 8081},
	}); err != nil {
		t.Fatal(err)
	}
	// The server drops port 8081, as a Tailscale filter drops a denied
	// connection: silently.
	l.sh(t, serverNode, "iptables -A INPUT -p tcp --dport 8081 -j DROP && iptables -A INPUT -p udp --dport 8081 -j DROP")

	// quiet drops pings, as a filter does. Its kernel would answer them.
	quietNode := l.node(t, "quiet")
	l.sh(t, quietNode, "iptables -A INPUT -p icmp -j DROP")

	host, quiet := lanAddr(serverNode), lanAddr(quietNode)
	cases := []struct {
		name      string
		spec      agent.ProbeSpec
		want      agent.Outcome
		connected bool
		peer      string
	}{
		{"tcp, listening", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: host, Port: 5432}, agent.Success, true, "server"},
		{"http, listening", agent.ProbeSpec{Proto: agent.ProtoHTTP, Host: host, Port: 80}, agent.Success, true, "server"},
		{"tcp, nothing listening", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: host, Port: 9}, agent.Refused, false, ""},
		{"http, nothing listening", agent.ProbeSpec{Proto: agent.ProtoHTTP, Host: host, Port: 9}, agent.Refused, false, ""},
		{"tcp, dropped", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: host, Port: 8081, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		// TEST-NET-1: the internal network has no route to it, so no
		// packet leaves the node.
		{"no route", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: "192.0.2.1", Port: 80, Timeout: agent.Duration(time.Second)}, agent.Error, false, ""},
		{"udp, listening", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 80}, agent.Success, false, "server"},
		{"udp, nothing listening", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 9}, agent.Refused, false, ""},
		{"udp, dropped", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 8081, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		{"icmp", agent.ProbeSpec{Proto: agent.ProtoICMP, Host: host}, agent.Success, false, ""},
		{"icmp, dropped", agent.ProbeSpec{Proto: agent.ProtoICMP, Host: quiet, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		{"tcp, through the lab network", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: host, Port: 5432, Via: lanInterface}, agent.Success, true, "server"},
		{"http, through the lab network", agent.ProbeSpec{Proto: agent.ProtoHTTP, Host: host, Port: 80, Via: lanInterface}, agent.Success, true, "server"},
		{"tcp, dropped, through the lab network", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: host, Port: 8081, Via: lanInterface, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		{"udp, through the lab network", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 80, Via: lanInterface}, agent.Success, false, "server"},
		{"udp, nothing listening, through the lab network", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 9, Via: lanInterface}, agent.Refused, false, ""},
		{"udp, dropped, through the lab network", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: host, Port: 8081, Via: lanInterface, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		{"udp, no route through the lab network", agent.ProbeSpec{Proto: agent.ProtoUDP, Host: "192.0.2.1", Port: 80, Via: lanInterface}, agent.Error, false, ""},
		{"icmp, through the lab network", agent.ProbeSpec{Proto: agent.ProtoICMP, Host: host, Via: lanInterface}, agent.Success, false, ""},
		{"icmp, dropped, through the lab network", agent.ProbeSpec{Proto: agent.ProtoICMP, Host: quiet, Via: lanInterface, Timeout: agent.Duration(time.Second)}, agent.Timeout, false, ""},
		{"icmp, no route through the lab network", agent.ProbeSpec{Proto: agent.ProtoICMP, Host: "192.0.2.1", Via: lanInterface}, agent.Error, false, ""},
		{"tcp, no route through the lab network", agent.ProbeSpec{Proto: agent.ProtoTCP, Host: "192.0.2.1", Port: 80, Via: lanInterface}, agent.Error, false, ""},
		{"http, no route through the lab network", agent.ProbeSpec{Proto: agent.ProtoHTTP, Host: "192.0.2.1", Port: 80, Via: lanInterface}, agent.Error, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := a.Probe(ctx, c.spec)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != c.want || res.Connected != c.connected || res.Peer != c.peer {
				t.Errorf("probe = %+v; want %s, connected %v, peer %q", res, c.want, c.connected, c.peer)
			}
			if c.connected && res.Connect <= 0 {
				t.Errorf("no connect time: %+v", res)
			}
			// A UDP probe that heard nothing says how often it asked, and that
			// silence isn't a refusal.
			if c.spec.Proto == agent.ProtoUDP && c.want == agent.Timeout && (res.Sent != 3 || res.Detail != "no reply to 3 datagrams in 1s: a timeout, not a refusal") {
				t.Errorf("a UDP timeout reads %+v", res)
			}
			if c.spec.Proto == agent.ProtoICMP && c.want == agent.Timeout && (res.Sent != 3 || res.Detail != "no reply to 3 pings in 1s") {
				t.Errorf("a ping's timeout reads %+v", res)
			}
			// Only the lookup of a route through an interface says NoRoute.
			if want := c.want == agent.Error && c.spec.Via != ""; res.NoRoute != want {
				t.Errorf("no route = %v, want %v: %+v", res.NoRoute, want, res)
			}
		})
	}

	// A node reaches its own address through the interface that holds it,
	// as a target that is its own positive control does.
	for _, spec := range []agent.ProbeSpec{
		{Proto: agent.ProtoTCP, Host: host, Port: 5432, Via: lanInterface},
		{Proto: agent.ProtoHTTP, Host: host, Port: 80, Via: lanInterface},
		{Proto: agent.ProtoUDP, Host: host, Port: 80, Via: lanInterface},
		{Proto: agent.ProtoICMP, Host: host, Via: lanInterface},
	} {
		if res, err := b.Probe(ctx, spec); err != nil || res.Outcome != agent.Success || (spec.Proto != agent.ProtoICMP && res.Peer != "server") {
			t.Errorf("%s to itself: %+v, %v", spec.Proto, res, err)
		}
	}

	// A ping that's turned away was answered, by something, so it isn't
	// silence. It isn't refused either: a ping has no port.
	l.sh(t, quietNode, "iptables -F INPUT && iptables -A INPUT -p icmp -j REJECT")
	if res, err := a.Probe(ctx, agent.ProbeSpec{Proto: agent.ProtoICMP, Host: quiet, Via: lanInterface}); err != nil || res.Outcome != agent.Error || res.NoRoute || res.Sent == 0 {
		t.Errorf("a ping turned away: %+v, %v; want an error, after sending", res, err)
	}
}

// Pings take no capability, and neither does binding them to an interface.
// Here the agent runs as nobody, in a node the sandbox adds none to.
func TestPingNeedsNoAddedCapability(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	server := l.node(t, "server")
	n, err := l.sb.StartNode(ctx, sandbox.NodeSpec{
		Name: "plain", Role: sandbox.RoleService, Image: nodeImage, Networks: []sandbox.Network{l.lan},
		Entrypoint: []string{"sh", "-c", "mkdir -m 700 /run/tailsuite && chown nobody /run/tailsuite && exec su -s /bin/sh nobody -c 'exec " + strings.Join(Entrypoint("plain"), " ") + "'"},
		Files:      []sandbox.File{AgentFile(agentBinary)},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := l.session(t, n)
	caps := l.sh(t, n, `cat /proc/[0-9]*/status | awk '/^Name:/ {name = $2} /^Uid:/ {uid = $2} /^CapEff:/ && name == "tailsuite-agent" && uid == 65534 {print $2}'`)
	if strings.TrimSpace(caps) != "0000000000000000" {
		t.Fatalf("nobody's agent has the capabilities %q, want none", caps)
	}
	if res, err := s.Probe(ctx, agent.ProbeSpec{Proto: agent.ProtoICMP, Host: lanAddr(server), Via: lanInterface}); err != nil || res.Outcome != agent.Success {
		t.Errorf("a ping without capabilities: %+v, %v; want success", res, err)
	}
}

// tailnetProbes are probes of every protocol to one address, through
// tailscale0.
func tailnetProbes(host string, timeout time.Duration) []agent.ProbeSpec {
	specs := []agent.ProbeSpec{
		{Proto: agent.ProtoTCP, Port: 80},
		{Proto: agent.ProtoHTTP, Port: 8080},
		{Proto: agent.ProtoUDP, Port: 80},
		{Proto: agent.ProtoICMP},
	}
	for i := range specs {
		specs[i].Host, specs[i].Via, specs[i].Timeout = host, "tailscale0", agent.Duration(timeout)
	}
	return specs
}

// outsider is a lab with a way out that must never be taken: laptop's
// default route leads to another lab node, outside, which is what the
// probes are aimed at, would answer them, and counts what it gets. Both are
// on an internal lab network, so nothing can go further.
type outsider struct {
	*lab
	node, outside sandbox.Node
	laptop        *Session
	// addr is outside's address. tunnelAddr is for laptop's tailscale0:
	// it's in the lab network's range, since the host's firewall drops
	// anything else on that network, and the count would miss it.
	addr, tunnelAddr string
}

func newOutsider(t *testing.T) *outsider {
	t.Helper()
	l := newLab(t)
	o := &outsider{lab: l, node: l.node(t, "laptop"), outside: l.node(t, "outside")}
	o.laptop = l.session(t, o.node)
	o.addr = lanAddr(o.outside)
	b := o.node.Addrs["lan"].As4()
	b[3] = 200
	o.tunnelAddr = netip.AddrFrom4(b).String()
	var want []agent.Listener
	for _, p := range tailnetProbes(o.addr, 0) {
		if p.Proto == agent.ProtoICMP {
			continue // its kernel answers those
		}
		want = append(want, agent.Listener{Proto: p.Proto, Port: p.Port})
	}
	if _, _, err := l.session(t, o.outside).SetListeners(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	l.sh(t, o.outside, "iptables -A INPUT -d "+o.addr)
	l.sh(t, o.node, "ip route flush dev "+lanInterface+" && ip route add default via "+o.addr+" dev "+lanInterface+" onlink")
	return o
}

// tunnel gives laptop a tailscale0, as tailscaled does, with no client
// behind it.
func (o *outsider) tunnel(t *testing.T) {
	t.Helper()
	o.sh(t, o.node, "ip tuntap add dev tailscale0 mode tun && ip link set tailscale0 up")
}

// received is how many packets reached outside.
func (o *outsider) received(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(o.sh(t, o.outside, "iptables -nvxL INPUT | awk 'NR==3 {print $1}'"))
}

// A probe goes through the tailnet or isn't sent: a node's other way out
// never carries one, even where something there would answer.
func TestProbesStayOnTheTailnet(t *testing.T) {
	ctx := context.Background()
	o := newOutsider(t)
	check := func(when string, noRoute bool, detail string) {
		t.Helper()
		for _, spec := range tailnetProbes(o.addr, 2*time.Second) {
			res, err := o.laptop.Probe(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != agent.Error || res.NoRoute != noRoute || !strings.Contains(res.Detail, detail) {
				t.Errorf("%s, %s: %+v; want an error, no route %v, saying %q", when, spec.Proto, res, noRoute, detail)
			}
		}
		if n := o.received(t); n != "0" {
			t.Errorf("%s: %s packets left the tailnet", when, n)
		}
	}
	// A node whose client isn't running wasn't cut off by the policy.
	check("no tailscale0", false, "no such network interface")
	o.tunnel(t)
	check("tailscale0 without an address", false, "no address")
	o.sh(t, o.node, "ip addr add "+o.tunnelAddr+"/32 dev tailscale0")
	check("no route through tailscale0", true, "network is unreachable")
	o.sh(t, o.node, "ip link set tailscale0 down")
	check("tailscale0 down", false, "is down")

	// The test can see what it says didn't happen: without a via, the same
	// probes reach outside.
	for _, spec := range tailnetProbes(o.addr, 2*time.Second) {
		spec.Via = ""
		if res, err := o.laptop.Probe(ctx, spec); err != nil || res.Outcome != agent.Success {
			t.Errorf("%s with no via: %+v, %v; want success", spec.Proto, res, err)
		}
	}
	if n := o.received(t); n == "0" {
		t.Error("outside counted nothing from probes it answered")
	}
}

// A route that changes once a probe has started doesn't let the rest of it
// out: the probe's socket is bound to tailscale0.
func TestARouteChangeNeverLetsAProbeOut(t *testing.T) {
	ctx := context.Background()
	o := newOutsider(t)
	o.tunnel(t)
	o.sh(t, o.node, "ip addr add "+o.tunnelAddr+"/32 dev tailscale0 && ip route add "+o.addr+"/32 dev tailscale0")
	var wg sync.WaitGroup
	for _, spec := range tailnetProbes(o.addr, 3*time.Second) {
		wg.Go(func() {
			res, err := o.laptop.Probe(ctx, spec)
			if err != nil || res.Outcome != agent.Timeout {
				t.Errorf("%s: %+v, %v; want a timeout", spec.Proto, res, err)
			}
		})
	}
	// The first packets are out; the next go a second after them.
	time.Sleep(300 * time.Millisecond)
	o.sh(t, o.node, "ip route del "+o.addr+"/32 dev tailscale0")
	wg.Wait()
	if n := o.received(t); n != "0" {
		t.Errorf("%s packets left the tailnet after the route changed", n)
	}
}

// `tailsuite up` and `tailsuite test` are separate processes. What one
// opens, the next finds, and both can be connected at once.
func TestListenersOutliveSessions(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	laptop := l.session(t, l.node(t, "laptop"))
	server := l.node(t, "server")
	want := []agent.Listener{{Proto: agent.ProtoTCP, Port: 5432}}

	up, err := Start(ctx, l.sb, server)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := up.SetListeners(ctx, want); err != nil {
		t.Fatal(err)
	}
	if err := up.Close(); err != nil {
		t.Fatalf("closing the first session: %v", err)
	}
	probe := agent.ProbeSpec{Proto: agent.ProtoTCP, Host: lanAddr(server), Port: 5432}
	if res, err := laptop.Probe(ctx, probe); err != nil || res.Outcome != agent.Success {
		t.Fatalf("after the first session closed: %+v, %v", res, err)
	}

	// Two sessions at once declare the same set; nothing changes.
	first, second := l.session(t, server), l.session(t, server)
	for _, s := range []*Session{first, second} {
		open, _, err := s.SetListeners(ctx, want)
		if err != nil || len(open) != 1 {
			t.Fatalf("declaring again: %+v, %v", open, err)
		}
	}
	// Declaring none closes it, for everyone.
	if _, _, err := second.SetListeners(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if open, _, err := first.Listeners(ctx); err != nil || len(open) != 0 {
		t.Errorf("the other session sees %+v, %v", open, err)
	}
	if res, err := laptop.Probe(ctx, probe); err != nil || res.Outcome != agent.Refused {
		t.Errorf("after declaring none: %+v, %v; want refused", res, err)
	}
}

// The agent is controlled through the sandbox, never over a network: a
// node with every packet dropped still answers.
func TestControlIsOutOfBand(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	n := l.node(t, "laptop")
	l.sh(t, n, "iptables -P INPUT DROP && iptables -P OUTPUT DROP && iptables -P FORWARD DROP")
	s := l.session(t, n)
	if _, err := s.Hello(ctx); err != nil {
		t.Fatalf("an isolated node's agent didn't answer: %v", err)
	}
	res, err := s.Probe(ctx, agent.ProbeSpec{Proto: agent.ProtoTCP, Host: "192.0.2.1", Port: 80, Timeout: agent.Duration(500 * time.Millisecond)})
	if err != nil {
		t.Fatalf("an isolated node couldn't run a probe: %v", err)
	}
	if res.Outcome == agent.Success {
		t.Errorf("a node with OUTPUT dropped connected: %+v", res)
	}
}

// The node's real process runs under the agent: tailscaled, in kernel
// mode, as the engines will run it.
func TestTailscaledUnderTheAgent(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	n := l.node(t, "laptop", "tailscaled", "--tun=tailscale0", "--statedir=/tmp/tailscale", "--no-logs-no-support")
	s := l.session(t, n)
	if _, err := s.Hello(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := sandbox.CheckKernelTUN(ctx, l.sb, n, "tailscale0")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 20s: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The node image's own adduser makes the accounts, and nothing it already had
// changes. The unit tests have a stand-in for it.
func TestAccountsOnTheNodeImage(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	n := l.node(t, "server")
	s := l.session(t, n)
	const files = "cat /etc/passwd /etc/group"
	before := l.sh(t, n, files)

	// The image has a group www-data, and no such account.
	names := []string{"root", "nobody", "deploy", "web-1", "_svc", "a" + strings.Repeat("0", 31), "www-data", "deploy", "Root"}
	for range 2 {
		got, err := s.MakeAccounts(ctx, names)
		if err != nil {
			t.Fatal(err)
		}
		for i, a := range got {
			if want := names[i] != "Root"; a.Exists != want || (a.Detail == "") != want {
				t.Errorf("%s: %+v, want it to exist: %t", names[i], a, want)
			}
		}
	}
	after := strings.Split(l.sh(t, n, files), "\n")
	for _, line := range strings.Split(before, "\n") {
		// Only the group that the new account www-data uses gains a member.
		if !slices.Contains(after, line) && !strings.HasPrefix(line, "www-data:") {
			t.Errorf("the image's %q is gone", line)
		}
	}
	// As Tailscale's SSH server looks an account and its groups up.
	for _, name := range names[:len(names)-1] {
		l.sh(t, n, fmt.Sprintf("getent passwd %[1]s && id %[1]s", name))
	}
	if got := strings.TrimSpace(l.sh(t, n, "getent passwd deploy | cut -d: -f7")); got != "/bin/sh" {
		t.Errorf("deploy's shell is %q", got)
	}
}

func TestStartFailsWithoutTheAgent(t *testing.T) {
	ctx := context.Background()
	l := newLab(t)
	n, err := l.sb.StartNode(ctx, sandbox.NodeSpec{Name: "bare", Image: nodeImage, Networks: []sandbox.Network{l.lan}, Entrypoint: []string{"sleep", "infinity"}})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Start(ctx, l.sb, n); err == nil {
		_ = s.Close()
		t.Fatal("Start succeeded in a node without the agent")
	}
}
