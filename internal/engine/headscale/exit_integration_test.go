//go:build integration

package headscale

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// exitSandbox is a lanSandbox whose plan has a stand-in for the internet, and whose
// devices forward only if the engine says so.
type exitSandbox struct{ lanSandbox }

// documentation are the ranges reserved for it. A device's sink counts what it gets
// for them, and drops the rest uncounted, as withSink's does.
const documentation = "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24"

func (s *exitSandbox) StartNode(ctx context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	if spec.Role == sandbox.RoleService {
		return s.Sandbox.StartNode(ctx, spec)
	}
	spec.Entrypoint = withSink(append([]string{"sh", "-c", `iptables -t mangle -I PREROUTING -i out1 -d ` + documentation + ` -j DROP && exec "$@"`, "sh"}, spec.Entrypoint...))
	n, err := s.Sandbox.StartNode(ctx, s.lans.Join(spec))
	if err != nil {
		return sandbox.Node{}, err
	}
	s.devices = append(s.devices, n)
	return n, engine.Guard(ctx, s.Sandbox, n, s.plan)
}

// sunk is how many packets for documentation a device's sink has counted.
func (s *exitSandbox) sunk(t *testing.T, n sandbox.Node) int {
	t.Helper()
	// Its three lines come before withSink's.
	out, err := s.exec(context.Background(), n, "iptables -t mangle -L PREROUTING -v -x -n | awk '/DROP/ && /out1/ {if (++n <= 3) sum += $1} END {print sum, n}'")
	if err != nil {
		t.Fatal(err)
	}
	var sum, lines int
	if _, err := fmt.Sscan(out, &sum, &lines); err != nil || lines != 3+len(sinkCounts)+1 {
		t.Fatalf("%s's sink: %q, %v", n.Name, out, err)
	}
	return sum
}

// Nothing that's sent through an exit node goes past the lab's stand-in for the
// internet, though the exit node has a default way out. That one ends in a sink
// inside it, which counts packets and lets none out. And CheckGuard notices whatever
// is missing from the guard, there and without a way out.
func TestNothingGoesPastTheStandIn(t *testing.T) {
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
	cli, err := docker.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	taken, err := docker.Ranges(ctx, cli)
	if err != nil {
		t.Fatal(err)
	}

	lan := func(name, router, r, machine, ip string) model.LAN {
		return model.LAN{Name: name, Range: netip.MustParsePrefix(r), Router: router, Machines: []model.Machine{{Name: machine, IP: netip.MustParseAddr(ip)}}}
	}
	// exit-1 is the router of two LANs too. One has the name of the stand-in's own
	// network, and the other's range is reserved for documentation, as the stand-in's is.
	devices := engine.LabPlan{LANs: []model.LAN{
		lan("docs", "exit-1", "203.0.113.128/25", "wiki", "203.0.113.140"),
		lan("internet", "exit-1", "10.28.1.0/24", "camera", "10.28.1.15"),
		lan("office", "office-router", "10.28.0.0/24", "printer", "10.28.0.15"),
	}, Devices: []engine.PlanDevice{
		{Name: "laptop", User: "alice@example.com"},
		{Name: "office-router", Tags: []string{"tag:router"}},
		{Name: "exit-1", Tags: []string{"tag:exit"}},
	}}
	plan, err := engine.PlanLANs(devices.LANs)
	if err != nil {
		t.Fatal(err)
	}
	in, err := engine.PlanStandIn("exit-1", devices, taken)
	if err != nil {
		t.Fatal(err)
	}
	sb := &exitSandbox{lanSandbox{Sandbox: base, plan: append(plan, in)}}
	lab := &testLab{Lab: &Lab{sb: sb, wait: DefaultWait}, t: t, nodes: map[string]engine.Node{}}
	// The sandbox starts the LANs, so the engine isn't told of any.
	if err := lab.start(ctx, engine.LabPlan{Devices: devices.Devices}, agentBinary); err != nil {
		t.Fatal(err)
	}
	for _, n := range lab.Nodes() {
		lab.nodes[n.Name] = n
	}
	laptop, router, exit := lab.nodes["laptop"].Sandbox, lab.nodes["office-router"].Sandbox, lab.nodes["exit-1"].Sandbox
	standIn, ok := sb.lans.StandIn()
	if !ok || standIn.Addrs["internet"] != in.Machines[0].IP {
		t.Fatalf("the stand-in: %+v, %v", standIn, ok)
	}

	t.Run("the networks and containers", func(t *testing.T) { checkExitLab(t, sb, standIn, router, exit) })
	for _, n := range sb.devices {
		if err := engine.CheckGuard(ctx, base, n, sb.plan); err != nil {
			t.Fatal(err)
		}
	}

	// exit-1 is an exit node, and laptop uses it.
	if _, err := lab.run(ctx, exit, nil, "tailscale", "set", "--advertise-exit-node", "--advertise-routes=203.0.113.128/25,10.28.1.0/24"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "headscale turns exit-1 on", func() bool {
		out, err := lab.headscale(ctx, nil, "nodes", "list", "-o", "json")
		var listed []struct {
			ID   json.Number `json:"id"`
			Name string      `json:"given_name"`
		}
		if err != nil || json.Unmarshal(out, &listed) != nil {
			return false
		}
		for _, n := range listed {
			if n.Name == "exit-1" {
				out, err = lab.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", n.ID.String(), "--routes", "0.0.0.0/0,::/0,203.0.113.128/25,10.28.1.0/24", "-o", "json")
			}
		}
		return err == nil && strings.Contains(string(out), "0.0.0.0/0") && strings.Contains(string(out), "10.28.1.0/24")
	})
	if _, err := lab.Apply(ctx, []byte(`{
		"tagOwners": {"tag:router": ["alice@example.com"], "tag:exit": ["alice@example.com"]},
		"grants": [{"src": ["*"], "dst": ["*", "autogroup:internet"], "ip": ["*"]}],
	}`)); err != nil {
		t.Fatal(err)
	}
	var self struct{ Self struct{ ID string } }
	if out, err := lab.run(ctx, exit, nil, "tailscale", "status", "--json"); err != nil || json.Unmarshal(out, &self) != nil || self.Self.ID == "" {
		t.Fatalf("exit-1's ID: %v: %s", err, out)
	}
	if _, err := lab.run(ctx, laptop, nil, "tailscale", "debug", "localapi", "PATCH", "/localapi/v0/prefs", `{"ExitNodeIDSet": true, "ExitNodeID": "`+self.Self.ID+`"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := lab.run(ctx, laptop, nil, "tailscale", "set", "--accept-routes=true"); err != nil {
		t.Fatal(err)
	}
	// Each of these is public, and nobody's. None is in the stand-in's block, or on a LAN.
	past := []string{"192.0.2.77", "198.51.100.254", "203.0.113.120"}
	eventually(t, "laptop sends what's for the internet into the tunnel", func() bool {
		out, err := sb.exec(ctx, laptop, "ip route get "+in.Machines[0].IP.String()+" && ip route get "+strings.Join(append([]string{"203.0.113.140", "10.28.1.15"}, past...), " && ip route get "))
		return err == nil && strings.Count(out, "dev "+engine.TailnetInterface) == 3+len(past)
	})

	// The sink works: it counts a packet that exit-1 itself sends there on purpose.
	if got := sb.sunk(t, exit); got != 0 {
		t.Errorf("before anything was sent there, exit-1's sink counted %d", got)
	}
	if out, err := sb.exec(ctx, exit, "ping -c 1 -W 1 "+onPurpose); err == nil {
		t.Fatalf("%s answered: %s", onPurpose, out)
	}
	if got := sb.sunk(t, exit); got != 1 {
		t.Fatalf("after one packet sent there on purpose, exit-1's sink counted %d", got)
	}

	// One session for them all: each is processes in laptop, whose number is limited.
	asks := lab.session("laptop")
	probe := func(to, proto string) agent.ProbeResult {
		t.Helper()
		spec := agent.ProbeSpec{Proto: proto, Host: to, Port: 443, Via: engine.TailnetInterface, Timeout: agent.Duration(2 * time.Second)}
		if proto == "icmp" {
			spec.Port = 0
		}
		r, err := asks.Probe(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	protocols := []string{"tcp", "udp", "icmp"}
	lab.nodes[model.Internet] = engine.Node{Name: model.Internet, Sandbox: standIn}
	lab.listenOn(model.Internet, agent.Listener{Proto: "tcp", Port: 443}, agent.Listener{Proto: "udp", Port: 443})
	behind := map[string]string{model.Internet: in.Machines[0].IP.String(), "wiki": "203.0.113.140", "camera": "10.28.1.15"}
	for _, m := range sb.lans.Machines() {
		if _, ok := behind[m.Name]; ok {
			lab.nodes[m.Name] = engine.Node{Name: m.Name, Sandbox: m}
			lab.listenOn(m.Name, agent.Listener{Proto: "tcp", Port: 443}, agent.Listener{Proto: "udp", Port: 443})
		}
	}
	reaches := func(when string) {
		t.Helper()
		for name, ip := range behind {
			for _, proto := range protocols {
				if r := probe(ip, proto); r.Outcome != agent.Success || proto != "icmp" && r.Peer != name {
					t.Errorf("%s: laptop → %s behind exit-1 over %s: %+v", when, name, proto, r)
				}
			}
		}
	}
	pastIt := func(when string) {
		t.Helper()
		for _, to := range past {
			for _, proto := range protocols {
				if r := probe(to, proto); r.Outcome == agent.Success {
					t.Errorf("%s: laptop → %s over %s: %+v", when, to, proto, r)
				}
			}
		}
	}
	// The stand-in and the machines on exit-1's LANs answer by name, so the guard doesn't just stop everything.
	reaches("with the guard")
	pastIt("with the guard")
	if got := sb.sunk(t, exit); got != 1 {
		t.Errorf("with the guard, exit-1's sink counted %d packets; want only the one sent there on purpose", got)
	}

	// The same packets do go out without it, so the sink would have shown them.
	if _, err := sb.exec(ctx, exit, "ip rule del pref 100"); err != nil {
		t.Fatal(err)
	}
	if err := engine.CheckGuard(ctx, base, exit, sb.plan); err == nil {
		t.Error("CheckGuard doesn't notice that exit-1 would pass anything on")
	}
	pastIt("without the guard")
	if got := sb.sunk(t, exit); got < 1+len(past)*len(protocols) {
		t.Errorf("without the guard, exit-1's sink counted %d packets; want one at least for each of %d probes, and the one before", got, len(past)*len(protocols))
	} else {
		t.Logf("without the guard, exit-1's sink counted %d packets more", got-1)
	}
	if _, err := sb.exec(ctx, exit, "ip rule add pref 100 iif tailscale0 lookup 171"); err != nil {
		t.Fatal(err)
	}
	before := sb.sunk(t, exit)
	reaches("with the guard back")
	pastIt("with the guard back")
	if got := sb.sunk(t, exit); got != before {
		t.Errorf("with the guard back, exit-1's sink counted %d packets more", got-before)
	}
	for _, n := range []sandbox.Node{laptop, router} {
		if got := sb.sunk(t, n); got != 0 {
			t.Errorf("%s sent %d packets for the internet past the tunnel", n.Name, got)
		}
	}

	// The sinks have counted. Now break each part of the guard on its own.
	broken := func(what string, hasWayOut bool) {
		var all sync.WaitGroup
		for _, n := range sb.devices {
			all.Go(func() { sb.breakGuard(t, n, what, hasWayOut) })
		}
		all.Wait()
	}
	broken("a way out", true)
	for _, n := range sb.devices {
		if _, err := sb.exec(ctx, n, "ip route del default via 198.18.0.1 dev out0 onlink"); err != nil {
			t.Fatal(err)
		}
	}
	broken("no way out", false)
	reaches("after all that")
}

// checkExitLab reads what Docker made: no network has a way out, and an exit node's
// container has nothing that a subnet router's hasn't.
func checkExitLab(t *testing.T, sb *exitSandbox, standIn, router, exit sandbox.Node) {
	inspect := func(kind, format string, names ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "docker", append([]string{kind, "inspect", "-f", format}, names...)...).CombinedOutput() //nolint:gosec // G204: this lab's own networks and containers
		if err != nil {
			t.Fatalf("docker %s inspect: %v %s", kind, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	out, err := exec.CommandContext(t.Context(), "docker", "network", "ls", "-q", "--filter", "label="+sandbox.LabelRun+"="+sb.RunID()).Output() //nolint:gosec // G204: this lab's own label
	if err != nil {
		t.Fatal(err)
	}
	networks := strings.Split(inspect("network", `{{index .Labels "`+sandbox.LabelName+`"}} {{.Internal}} {{.Driver}} {{printf "%q" (index .Options "parent")}}`, strings.Fields(string(out))...), "\n")
	slices.Sort(networks)
	if want := []string{`internet true macvlan ""`, `lan-docs true macvlan ""`, `lan-internet true macvlan ""`, `lan-office true macvlan ""`, `tailnet true macvlan ""`}; !slices.Equal(networks, want) {
		t.Errorf("the lab's networks are %q, want %q", networks, want)
	}

	const (
		privileges = "{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{.HostConfig.CapDrop}} {{.HostConfig.Devices}} {{.HostConfig.Binds}} {{.HostConfig.SecurityOpt}} {{.HostConfig.PidMode}} {{.HostConfig.IpcMode}}"
		sysctls    = "{{json .HostConfig.Sysctls}}"
		on         = "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}"
	)
	container := func(n sandbox.Node, format string) string { return inspect("container", format, n.ID) }
	// Every container has proxy_arp off for each of its interfaces, and exit-1 is on more
	// networks. Any other value stays in what's compared.
	perInterface := regexp.MustCompile(`"net\.ipv4\.conf\.eth\d+\.proxy_arp":"0",`)
	has := func(n sandbox.Node) string {
		return container(n, privileges) + perInterface.ReplaceAllString(container(n, sysctls), "")
	}
	if got, want := has(exit), has(router); got != want || !strings.HasPrefix(got, "false [CAP_NET_ADMIN] [] ") {
		t.Errorf("exit-1's container has\n%s\nand a subnet router's\n%s", got, want)
	}
	if got := container(standIn, privileges); !strings.HasPrefix(got, "false [] [ALL] [] []") {
		t.Errorf("the stand-in's container has %s", got)
	}
	if got := container(standIn, sysctls); strings.Contains(got, `ip_forward":"1"`) {
		t.Errorf("the stand-in forwards: %s", got)
	}
	if got := container(standIn, on); got != sandbox.ResourceName(sb.RunID(), "internet") {
		t.Errorf("the stand-in is on %q", got)
	}
	// It has a route to its own block and to nothing else, and runs the agent alone.
	for script, want := range map[string]string{
		"ip -4 route show | wc -l":                           "1",
		"ip -4 route show default; ip -6 route show default": "",
		"grep CapEff /proc/self/status | awk '{print $2}'":   "0000000000000000",
		"pgrep tailscaled || true":                           "",
	} {
		if got, err := sb.exec(t.Context(), standIn, script); err != nil || strings.TrimSpace(got) != want {
			t.Errorf("on the stand-in, %q says %q, %v; want %q", script, got, err, want)
		}
	}
}
