//go:build integration

package headscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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

// lanSandbox adds LANs to a lab, as the engine itself does, and a way out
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
var sinkCounts = []string{"10.20.0.0/16", "10.21.0.0/16", "10.22.0.0/16", "10.99.0.1", "100.64.0.0/10", onPurpose}

// withSink runs a device's command with the default route there from the start,
// as Docker's own would be: one that comes while a node joins makes it join
// again, with a used key.
//
// The sink is the far end of a cable inside the device, so nothing can get out,
// whatever the guard does.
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
	spec.Forward = true // as where the computer passes packets on, and so does each container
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

// got is what a device's sink got for each of sinkCounts, in packets.
func (s *lanSandbox) got(t *testing.T, n sandbox.Node) []string {
	t.Helper()
	out, err := s.exec(context.Background(), n, "iptables -t mangle -L PREROUTING -v -x -n | awk '/DROP/ && /out1/ {print $1}'")
	if err != nil {
		t.Fatal(err)
	}
	counts := strings.Fields(out)
	if len(counts) != len(sinkCounts)+1 {
		t.Fatalf("%s's sink: %q", n.Name, out)
	}
	return counts[:len(sinkCounts)]
}

// counted is that for each device.
func (s *lanSandbox) counted(t *testing.T) string {
	t.Helper()
	var all []string
	for _, n := range s.devices {
		all = append(all, n.Name+" "+strings.Join(s.got(t, n), "/"))
	}
	return strings.Join(all, ", ")
}

// each is what counted gives when every sink has the same counts.
func (s *lanSandbox) each(counts string) string {
	var all []string
	for _, n := range s.devices {
		all = append(all, n.Name+" "+counts)
	}
	return strings.Join(all, ", ")
}

// breakGuard takes each rule of a device's guard out, one at a time, and moves
// each of its addresses to an interface of another kind, and wants CheckGuard to
// notice, and to say which. Where nodes have no way out, which makes it harder to
// tell, it also puts things before a whole guard. what is how the lab is set up
// meanwhile.
func (s *lanSandbox) breakGuard(t *testing.T, n sandbox.Node, what string, hasWayOut bool) {
	ctx := context.Background()
	run := func(script string) string {
		out, err := s.exec(ctx, n, script)
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
		return strings.TrimSpace(out)
	}
	addrs := strings.Fields(run("ip -o -4 addr show | awk '{print $4, $2}'"))
	iface := func(a netip.Addr) string {
		i := slices.IndexFunc(addrs, func(f string) bool { return strings.HasPrefix(f, a.String()+"/") })
		if i < 0 {
			t.Errorf("%s has no %s", n.Name, a)
			return ""
		}
		return addrs[i+1]
	}
	var lab netip.Addr
	for name, a := range n.Addrs {
		if name == "tailnet" {
			lab = a
		}
	}
	type broken struct{ how, back, want string }
	var ways []broken
	// Take one of the guard's rules out. The first is how ip lists it.
	without := func(listed, kind, rule string) {
		ways = append(ways, broken{"ip " + kind + " del " + rule, "ip " + kind + " add " + rule, `doesn't have "` + listed + `"`})
	}
	// Leave them all, and put something else before them.
	ahead := func(kind, rule, want string) {
		if hasWayOut {
			return
		}
		ways = append(ways, broken{"ip " + kind + " add " + rule, "ip " + kind + " del " + rule, want})
	}
	// Leave them all, and move an address. A dummy interface isn't macvlan.
	elsewhere := func(a netip.Addr, andBack, network string) {
		from := iface(a)
		at := addrs[slices.Index(addrs, from)-1]
		ways = append(ways, broken{
			"ip link add far0 type dummy && ip link set far0 up && ip addr del " + at + " dev " + from + " && ip addr add " + at + " dev far0",
			"ip link del far0 && ip addr add " + at + " brd + dev " + from + andBack,
			"its interface far0 on " + network + " isn't a macvlan one",
		})
	}
	for _, l := range s.plan {
		r := l.Range.String()
		// With this one, the node itself answers a ping for the machine.
		machine := "local " + l.Machines[0].IP.String() + " dev lo table local"
		ahead("route", machine, "its kernel has \""+machine)
		without("throw "+r+" metric 4096", "route", "throw "+r+" metric 4096")
		if l.Router != n.Name {
			ahead("route", r+" dev "+iface(lab), l.String()+" out of "+iface(lab)+" by table main, past the tunnel")
			continue
		}
		via := iface(l.RouterIP)
		without(r+" dev "+via+" table 171 scope link src "+l.RouterIP.String(), "route", r+" dev "+via+" src "+l.RouterIP.String()+" table 171")
		// Inside its range, of whatever size that is.
		inside := func(more int) string { return netip.PrefixFrom(l.Range.Addr(), l.Range.Bits()+more).String() }
		part := "local " + inside(1) + " dev lo table local"
		ahead("route", part, "its kernel has \""+part)
		without("101: from all to "+r+" lookup 171", "rule", "pref 101 to "+r+" lookup 171")
		ahead("rule", "pref 50 to "+r+" iif lo lookup main", "from all to "+r+" iif lo lookup main\", which goes before")
		ahead("route", inside(2)+" dev "+iface(lab)+" table 171", inside(2)+" dev "+iface(lab)+" table 171 scope link\", which goes before")
		// Taking the address away takes the guard's route along.
		elsewhere(l.RouterIP, " && ip route replace "+r+" dev "+via+" src "+l.RouterIP.String()+" table 171", l.String())
	}
	if in, ok := s.exitNodeOf(n); ok {
		// What only an exit node has.
		own, via := in.RouterIP.String(), iface(in.RouterIP)
		back := " && ip route replace " + in.Range.String() + " dev " + via + " src " + own + " table 171"
		ways = append(ways, broken{
			"ip addr del " + own + "/32 dev " + via + " && ip addr add " + own + "/28 brd + dev " + via + back,
			"ip addr del " + own + "/28 dev " + via + " && ip addr add " + own + "/32 dev " + via + back,
			"is " + own + "/28, not a /32",
		})
		without("unreachable default dev lo table 171 metric 1024 pref medium", "-6 route", "unreachable default table 171")
		without("100: from all iif tailscale0 lookup 171", "-6 rule", "pref 100 iif tailscale0 lookup 171")
		ahead("-6 rule", "pref 50 iif tailscale0 lookup main", "50: from all iif tailscale0 lookup main\", which goes before")
		ahead("-6 route", "unreachable 2000::/3 table 171", "which goes before")
	}
	elsewhere(lab, "", "the lab's own network")
	without("throw 100.64.0.0/10 metric 4096", "route", "throw 100.64.0.0/10 metric 4096")
	without("unreachable default table 171", "route", "unreachable default table 171")
	without("100: from all iif tailscale0 lookup 171", "rule", "pref 100 iif tailscale0 lookup 171")
	at := addrs[slices.Index(addrs, iface(lab))-1]
	near := netip.MustParsePrefix(at).Masked().String()
	without("102: from all to "+near+" lookup main", "rule", "pref 102 to "+near+" lookup main")
	ahead("rule", "pref 50 iif tailscale0 to "+near+" lookup main", "which goes before")
	ahead("rule", "pref 50 iif tailscale0 ipproto tcp dport 443 lookup main", "which goes before")
	// All but Tailscale's own table, 52, which it changes whenever it likes.
	const all = "(ip -4 rule show; ip -4 route show table all | grep -v ' table 52'; ip -6 rule show; ip -6 route show table all | grep ' table 171') | sort"
	whole := run(all)
	if err := engine.CheckGuard(ctx, s.Sandbox, n, s.plan); err != nil {
		t.Errorf("%s, with the guard whole: %v", what, err)
	}
	// Each command puts the last one back first.
	back := "true"
	for _, w := range ways {
		run(back + " && " + w.how)
		back = w.back
		err := engine.CheckGuard(ctx, s.Sandbox, n, s.plan)
		if err == nil || !strings.Contains(err.Error(), "node "+n.Name) || !strings.Contains(err.Error(), w.want) {
			t.Errorf("%s: after %q on %s, CheckGuard says %v; want %q in it", what, w.how, n.Name, err, w.want)
		} else {
			t.Logf("%s: %s: after %q: %v", what, n.Name, w.how, err)
		}
	}
	if now := run(back + " && " + all); now != whole {
		t.Errorf("%s: %s isn't as it was:\n%s\nbefore:\n%s", what, n.Name, now, whole)
	}
}

// exitNodeOf is the stand-in for the internet that a device is the exit node of. A LAN
// may be called internet too, so it goes by the machine, whose name nothing else has.
func (s *lanSandbox) exitNodeOf(n sandbox.Node) (engine.LAN, bool) {
	i := slices.IndexFunc(s.plan, func(l engine.LAN) bool { return l.Router == n.Name && l.Machines[0].Name == model.Internet })
	if i < 0 {
		return engine.LAN{}, false
	}
	return s.plan[i], true
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("still not after 30 s: %s", what)
		}
	}
}

// Nothing in a lab with LANs goes past them, on nodes that have a way out. And
// CheckGuard notices whatever is missing from the guard, there and on nodes
// that have none, as in headscale's own labs.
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
	// route is wider still, and has office-router's LANs in it. phone's leads to no
	// LAN at all.
	lan := func(name, router, r, machine, ip string) model.LAN {
		return model.LAN{Name: name, Range: netip.MustParsePrefix(r), Router: router, Machines: []model.Machine{{Name: machine, IP: netip.MustParseAddr(ip)}}}
	}
	plan, err := engine.PlanLANs([]model.LAN{
		lan("annex", "annex-router", "10.21.0.0/24", "camera", "10.21.0.15"),
		lan("office", "office-router", "10.20.0.0/24", "printer", "10.20.0.15"),
		lan("workshop", "office-router", "10.20.8.0/24", "lathe", "10.20.8.15"),
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]string{"office-router": "10.20.0.0/16", "annex-router": "10.0.0.0/8", "phone": "10.22.0.0/16"}
	sb := &lanSandbox{Sandbox: base, plan: plan}
	lab := &testLab{Lab: &Lab{sb: sb, wait: DefaultWait}, t: t, nodes: map[string]engine.Node{}}
	if err := lab.start(ctx, engine.LabPlan{Devices: []engine.PlanDevice{
		// Two run an SSH server too, whose client may set up more in the kernel.
		{Name: "laptop", User: "alice@example.com", SSH: true},
		{Name: "phone", User: "alice@example.com"}, // it leaves
		{Name: "office-router", Tags: []string{"tag:router"}, SSH: true},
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
	// turnOn turns on this route of a router and no other, so none for "".
	turnOn := func(router, route string) bool {
		out, err := lab.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", ids[router], "--routes", route, "-o", "json")
		return err == nil && strings.Contains(string(out), route)
	}
	for _, n := range lab.Nodes() {
		lab.nodes[n.Name] = n
		if _, err := lab.run(ctx, n.Sandbox, nil, "tailscale", "set", "--accept-routes=true", "--advertise-routes="+routes[n.Name]); err != nil {
			t.Fatal(err)
		}
		if r := routes[n.Name]; r != "" {
			eventually(t, "headscale turns on the route of "+n.Name, func() bool { return turnOn(n.Name, r) })
		}
	}
	if _, err := lab.Apply(ctx, []byte(`{
		"tagOwners": {"tag:router": ["alice@example.com"]},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
	}`)); err != nil {
		t.Fatal(err)
	}
	laptop, phone, office, annex := lab.nodes["laptop"].Sandbox, lab.nodes["phone"].Sandbox, lab.nodes["office-router"].Sandbox, lab.nodes["annex-router"].Sandbox
	leavesBy := func(n sandbox.Node, to string) string {
		out, _ := sb.exec(ctx, n, "ip route get "+to)
		f := strings.Fields(out)
		if i := slices.Index(f, "dev"); i >= 0 {
			return f[i+1]
		}
		return out
	}
	eventually(t, "every route is in the kernels", func() bool {
		return leavesBy(phone, "10.20.0.15") == engine.TailnetInterface && leavesBy(laptop, "10.20.0.15") == engine.TailnetInterface && leavesBy(laptop, "10.99.0.1") == engine.TailnetInterface && leavesBy(laptop, "10.22.0.9") == engine.TailnetInterface &&
			leavesBy(office, "10.99.0.1") == engine.TailnetInterface && leavesBy(annex, "10.20.0.15") == engine.TailnetInterface
	})

	// The sinks work: each counts one packet sent there on purpose. Until then
	// there was none, though the devices have been running and joining.
	none, onlyOurs := sb.each("0/0/0/0/0/0"), sb.each("0/0/0/0/0/1")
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

	for _, n := range sb.devices {
		if err := engine.CheckGuard(ctx, base, n, plan); err != nil {
			t.Error(err)
		}
		// What CheckGuard has to take for sound, for whoever reads the log.
		out, err := sb.exec(ctx, n, "ip -4 route show table local")
		if err != nil {
			t.Error(err)
		}
		t.Logf("%s's own addresses, in its kernel's first table:\n%s", n.Name, out)
	}
	for _, n := range []engine.Node{lab.nodes["laptop"], lab.nodes["office-router"]} {
		if s, err := lab.SSHServer(ctx, n); err != nil || !s.On || !s.Current {
			t.Errorf("%s runs no SSH server with this policy: %+v, %v", n.Name, s, err)
		}
	}
	// The computer is on none of the lab's networks, its own included, so it
	// takes nothing that's sent to a node that's gone (0068).
	for _, n := range slices.Concat(sb.devices, sb.lans.Machines()) {
		// Nor does a node take what's another's, whatever the computer's settings.
		if out, err := sb.exec(ctx, n, "cat /proc/sys/net/ipv4/conf/*/proxy_arp | sort -u"); err != nil || out != "0\n" {
			t.Errorf("%s may answer for another's address: %q, %v", n.Name, out, err)
		}
		for name, a := range n.Addrs {
			out, err := sb.exec(ctx, n, `ip -d link show "$(ip -o -4 addr show to `+a.String()+` | awk '{print $2}')"`)
			if err != nil || !strings.Contains(out, " macvlan mode bridge ") {
				t.Errorf("%s isn't on %s by a macvlan interface: %q, %v", n.Name, name, out, err)
			}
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
	for _, to := range []string{"10.20.9.9", "10.99.0.1", "10.22.0.9"} {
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

	// Without the guard on the router whose route leads to no LAN, it would have gone
	// out there. phone takes annex-router's wider route too, so that one has to go.
	if _, err := sb.exec(ctx, phone, "ip rule del pref 100; ip route del 10.0.0.0/8 dev tailscale0 table 52"); err != nil {
		t.Fatal(err)
	}
	if err := engine.CheckGuard(ctx, base, phone, plan); err == nil || !strings.Contains(err.Error(), "node phone") {
		t.Errorf("CheckGuard doesn't notice that phone would pass anything on: %v", err)
	}
	probe("laptop", "10.22.0.9", "icmp")
	if got := sb.counted(t); !strings.Contains(got, "phone 0/0/") || strings.Contains(got, "phone 0/0/0/") {
		t.Errorf("without phone's guard, the sinks counted %s (for %v)", got, sinkCounts)
	}
	if _, err := sb.exec(ctx, phone, "ip rule add pref 100 iif tailscale0 lookup 171 && iptables -t mangle -Z PREROUTING && ! ping -c 1 -W 1 "+onPurpose); err != nil {
		t.Fatal(err)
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
	if _, err := sb.exec(ctx, phone, "echo early | nc -u -w 1 10.20.0.15 9999"); err != nil {
		t.Fatal(err)
	}
	addr := lab.nodes["phone"].IPv4.String()
	if got := leavesBy(office, addr); got != engine.TailnetInterface {
		t.Fatalf("office-router sends to phone through %s before it leaves", got)
	}
	if _, err := lab.headscale(ctx, nil, "nodes", "delete", "--identifier", ids["phone"], "--force"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "office-router has no route to phone", func() bool { return leavesBy(office, addr) != engine.TailnetInterface })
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

	// A lab without a LAN, but with a way out, has the same guard (0070). Here laptop
	// has something to send to phone, which has left (#240). And without that guard
	// it goes out, which the sink shows.
	reguard := func(plan []engine.LAN) {
		if _, err := sb.exec(ctx, laptop, "ip route flush table 171; ip rule del pref 100; ip rule del pref 102; ip route show type throw | while read r; do ip route del $r; done"); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(engine.Guard(ctx, base, laptop, plan), engine.CheckGuard(ctx, base, laptop, plan)); err != nil {
			t.Fatal(err)
		}
	}
	// Only what's for the tailnet counts. laptop's own client may look for a direct path
	// to office-router at any moment, by its addresses on the LANs. A lab without a LAN
	// has no such address, and its guard no line for one.
	toTailnet := func() string { return sb.got(t, laptop)[slices.Index(sinkCounts, "100.64.0.0/10")] }
	reguard(nil)
	eventually(t, "laptop has no route to phone", func() bool { return leavesBy(laptop, addr) != engine.TailnetInterface })
	if out, err := sb.exec(ctx, laptop, "ping -c 1 -W 1 "+addr); err == nil {
		t.Errorf("laptop reached phone, which has left: %s", out)
	}
	if got := toTailnet(); got != "0" {
		t.Errorf("with the guard of a lab without a LAN, laptop's sink counted %s for the tailnet, want none", got)
	}
	if _, err := sb.exec(ctx, laptop, "ip route del throw 100.64.0.0/10 metric 4096; ! ping -c 1 -W 1 "+addr); err != nil {
		t.Error(err)
	}
	if got := toTailnet(); got != "1" {
		t.Errorf("without that guard, laptop's sink counted %s for the tailnet, want the ping", got)
	}
	reguard(plan)

	// The sinks have counted. Now break each part of the guard on its own, in
	// labs of four kinds: whether nodes have a way out, and whether another
	// router's wider route is on, which can hide that a rule is missing.
	broken := func(what string, hasWayOut bool) {
		var all sync.WaitGroup
		for _, n := range []sandbox.Node{laptop, office, annex} {
			all.Go(func() { sb.breakGuard(t, n, what, hasWayOut) })
		}
		all.Wait()
	}
	wayOut := func(change string) {
		for _, n := range []sandbox.Node{laptop, office, annex} {
			if _, err := sb.exec(ctx, n, "ip route "+change+" default via 198.18.0.1 dev out0 onlink"); err != nil {
				t.Fatal(err)
			}
		}
	}
	broken("a way out, two routers' routes", true)
	wayOut("del")
	broken("no way out, two routers' routes", false)
	eventually(t, "headscale turns off the route of annex-router", func() bool { return turnOn("annex-router", "") })
	eventually(t, "nobody has the route of annex-router", func() bool {
		return leavesBy(office, "10.99.0.1") != engine.TailnetInterface && leavesBy(laptop, "10.99.0.1") != engine.TailnetInterface
	})
	broken("no way out, one router's route", false)
	wayOut("add")
	broken("a way out, one router's route", true)
}
