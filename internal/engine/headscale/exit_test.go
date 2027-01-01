package headscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// exitLab is alice's laptop, bob's phone, and exit-1, an exit node that's the router
// of the LAN annex too, with camera on it. Like lanLab, it's about what the engine
// asks for, waits for and says: TestExitNodeOnHeadscale has the real one.
type exitLab struct {
	sandbox.Sandbox // what it doesn't script isn't called
	mu              sync.Mutex
	log             []string
	approved        []string // exit-1's
	grants          []policy.Grant
	chosen          map[string]string // the exit node that each device is told to use
	late            map[string]int    // as lanLab's
	fails           map[string]string // how a command that has this in it fails
	// deaf takes a choice of an exit node and forgets it; passes is an exit node whose
	// guard lets everything through; noID is one whose network map has no ID.
	deaf, passes, noID bool
}

const (
	annexRange = "10.30.0.0/24"
	cameraIP   = "10.30.0.15"
	standInIP  = "198.51.100.2"
	exitID     = "nExit1"
)

var exitLabIPs = map[string]string{"laptop": "100.64.0.1", "phone": "100.64.0.2", "exit-1": "100.64.0.3"}

func (s *exitLab) RunID() string { return "0a1b2c3d" }

func (s *exitLab) yet(what string) bool {
	if s.late[what] > 0 {
		s.late[what]--
		return false
	}
	return true
}

func (s *exitLab) netmap(node string) string {
	on := func(r string) bool { return slices.Contains(s.approved, r) }
	source := map[string]string{"alice@example.com": exitLabIPs["laptop"], "bob@example.com": exitLabIPs["phone"], engine.MarkerSource: "192.0.2.77", "*": "100.64.0.0/10"}
	type rule struct {
		SrcIPs   []string
		IPProto  []int
		DstPorts []engine.DstPort
	}
	rules, reversed, routes := []rule{}, false, map[string][]string{}
	for _, g := range s.grants {
		src := g.Src[0]
		if ip, ok := source[src]; ok {
			src = ip
		}
		first, last := uint16(0), uint16(65535)
		if n, err := fmt.Sscanf(g.IP[0], "tcp:%d", &first); n == 1 && err == nil {
			last = first
		}
		to := g.Dst
		if to[0] == "autogroup:internet" {
			to = []string{"0.0.0.0-9.255.255.255", "11.0.0.0-100.63.255.255", "100.128.0.0-255.255.255.255", "2000::/3"}
		}
		r := rule{SrcIPs: []string{src}, IPProto: []int{6}}
		for _, d := range to {
			r.DstPorts = append(r.DstPorts, engine.DstPort{IP: d, Ports: engine.PortRange{First: first, Last: last}})
		}
		reversed = reversed || src == cameraIP && to[0] == exitLabIPs["exit-1"]
		lan, internet := strings.HasPrefix(to[0], "10.") && on(annexRange), g.Dst[0] == "autogroup:internet" && on("0.0.0.0/0")
		if to[0] == "*" || node == "exit-1" && (on("0.0.0.0/0") || lan || strings.HasPrefix(to[0], "100.64.")) && (g.Src[0] != engine.MarkerSource || s.yet("marker")) {
			rules = append(rules, r)
		}
		if lan && src != "192.0.2.77" {
			routes[src] = append(routes[src], annexRange)
		}
		if internet {
			if routes[src] = append(routes[src], []string{}...); s.yet("peer's route") {
				routes[src] = append(routes[src], "0.0.0.0/0", "::/0")
			}
		}
	}
	type host struct {
		StableID              string `json:",omitempty"`
		Addresses, AllowedIPs []string
		HomeDERP              int
		Online                bool
	}
	at := func(name string, more ...string) host {
		own := exitLabIPs[name] + "/32"
		return host{Addresses: []string{own}, AllowedIPs: append([]string{own}, more...), HomeDERP: 999, Online: true}
	}
	nm := struct {
		SelfNode          host
		PacketFilterRules []rule
		Peers             []host
	}{SelfNode: at(node), PacketFilterRules: rules}
	if node == "exit-1" {
		if on("0.0.0.0/0") && s.yet("own map") {
			nm.SelfNode.AllowedIPs = append(nm.SelfNode.AllowedIPs, "0.0.0.0/0", "::/0")
		}
		if on(annexRange) && reversed && s.yet("reversed") {
			nm.SelfNode.AllowedIPs = append(nm.SelfNode.AllowedIPs, annexRange)
		}
		if !s.noID {
			nm.SelfNode.StableID = exitID
		}
		for _, d := range []string{"laptop", "phone"} {
			if _, ok := routes[exitLabIPs[d]]; ok {
				nm.Peers = append(nm.Peers, at(d))
			}
		}
	} else if r, ok := routes[exitLabIPs[node]]; ok {
		nm.Peers = append(nm.Peers, at("exit-1", r...))
	}
	b, err := json.Marshal(nm)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (s *exitLab) Exec(_ context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	s.mu.Lock() // the engine asks every device at once
	defer s.mu.Unlock()
	var in []byte
	if spec.Stdin != nil {
		in, _ = io.ReadAll(spec.Stdin)
	}
	cmd := strings.Join(spec.Cmd, " ")
	s.log = append(s.log, n.Name+": "+cmd)
	for part, words := range s.fails {
		if strings.Contains(cmd, part) {
			_, _ = io.WriteString(spec.Stderr, words)
			return 1, nil
		}
	}
	say := func(out string) (int, error) {
		_, err := io.WriteString(spec.Stdout, out)
		return 0, err
	}
	switch {
	case cmd == "headscale health":
		return 0, nil
	case cmd == "headscale nodes list -o json":
		b, err := json.Marshal([]map[string]any{{"id": "3", "given_name": "exit-1", "available_routes": []string{annexRange, "0.0.0.0/0", "::/0"}, "approved_routes": s.approved}})
		if err != nil {
			return -1, err
		}
		return say(string(b))
	case strings.HasPrefix(cmd, "headscale nodes approve-routes --identifier 3 --routes "):
		s.approved = slices.DeleteFunc(strings.Split(spec.Cmd[6], ","), func(r string) bool { return r == "" })
		return 0, nil
	case cmd == "headscale policy set -f /dev/stdin":
		f, err := policy.Parse(in)
		if err != nil {
			return -1, err
		}
		s.grants = f.Policy.Grants
		return 0, nil
	case cmd == "tailscale debug netmap":
		return say(s.netmap(n.Name))
	case cmd == "tailscale debug prefs":
		return say(fmt.Sprintf(`{"ExitNodeID": %q, "ExitNodeIP": ""}`, s.chosen[n.Name]))
	case strings.HasPrefix(cmd, "tailscale debug localapi PATCH /localapi/v0/prefs "):
		var p struct {
			ExitNodeIDSet bool
			ExitNodeID    string
		}
		if err := json.Unmarshal([]byte(spec.Cmd[5]), &p); err != nil || !p.ExitNodeIDSet {
			return -1, fmt.Errorf("%s: %w", cmd, err)
		}
		if !s.deaf {
			s.chosen[n.Name] = p.ExitNodeID
		}
		return 0, nil
	case cmd == "ip -batch -": // where a device sends what it may reach
		var out strings.Builder
		for line := range strings.Lines(string(in)) {
			to := strings.TrimSpace(strings.TrimPrefix(line, "route get "))
			if to == standInIP && (s.chosen[n.Name] != exitID || !s.yet("kernel")) {
				_, _ = io.WriteString(spec.Stderr, "RTNETLINK answers: Network unreachable\nCommand failed -:1\n")
				_, err := io.WriteString(spec.Stdout, out.String())
				return 1, err
			}
			out.WriteString(to + " dev tailscale0 table 52 src " + exitLabIPs[n.Name] + " uid 0 \n    cache \n")
		}
		return say(out.String())
	}
	return s.kernel(n.Name == "exit-1", cmd, spec)
}

// kernel answers the guard's questions, as the kernels do with it in place.
func (s *exitLab) kernel(exit bool, cmd string, spec sandbox.ExecSpec) (int, error) {
	out, ok := map[string]string{
		"ip -o -4 addr show": "5: eth0    inet 172.18.0.4/16 brd 172.18.255.255 scope global eth0\n",
		"ip -o -d link show": "5: eth0@if6: <UP> mtu 1500 \\    macvlan mode bridge addrgenmode eui64\n",
		"ip -4 -batch -": "0:	from all lookup local\n102:	from all to 172.18.0.0/16 lookup main\n32766:	from all lookup main\n" +
			"unreachable default table 171 \nthrow 10.30.0.0/24 metric 4096 \nthrow 198.51.100.0/28 metric 4096 \nthrow 100.64.0.0/10 metric 4096 \n",
		"ip -6 -batch -": "0:	from all lookup local\n100:	from all iif tailscale0 lookup 171\n32766:	from all lookup main\nunreachable default dev lo table 171 metric 1024 pref medium\n",
	}[cmd]
	if cmd == "ip -4 -batch -" && (!exit || !s.passes) {
		out += "100:	from all iif tailscale0 lookup 171\n"
	}
	if exit {
		out += map[string]string{
			"ip -o -4 addr show": "7: eth7    inet 10.30.0.254/24 brd 10.30.0.255 scope global eth7\n8: eth8    inet 198.51.100.14/32 scope global eth8\n",
			"ip -o -d link show": "7: eth7@if8: <UP> mtu 1500 \\    macvlan mode bridge addrgenmode eui64\n8: eth8@if9: <UP> mtu 1500 \\    macvlan mode bridge addrgenmode eui64\n",
			"ip -4 -batch -": "101:	from all to 10.30.0.0/24 lookup 171\n101:	from all to 198.51.100.0/28 lookup 171\n" +
				"10.30.0.0/24 dev eth7 table 171 scope link src 10.30.0.254 \n198.51.100.0/28 dev eth8 table 171 scope link src 198.51.100.14 \n",
		}[cmd]
		for to, iface := range map[string]string{"10.30.0.253": "eth7", "198.51.100.13": "eth8"} {
			if strings.HasPrefix(cmd+" ", "ip route get "+to+" ") {
				out, ok = to+" dev "+iface+" table 171 uid 0 \n", true
			}
		}
	}
	switch {
	case ok:
		_, err := io.WriteString(spec.Stdout, out)
		return 0, err
	case strings.HasPrefix(cmd, "ip ") && strings.Contains(cmd, "route get "):
		_, err := io.WriteString(spec.Stderr, "RTNETLINK answers: Network unreachable\n")
		return 2, err
	}
	return -1, fmt.Errorf("not scripted: %s", cmd)
}

// at is the place of the first command that has this in it, or -1, and ran how many do.
func (s *exitLab) at(command string) int {
	return slices.IndexFunc(s.log, func(l string) bool { return strings.Contains(l, command) })
}

func (s *exitLab) ran(command string) (n int) {
	for _, l := range s.log {
		if strings.Contains(l, command) {
			n++
		}
	}
	return n
}

const choosing = "localapi PATCH"

// exitPlan is exitLab's, where tofu/ turns on these routes of exit-1.
func exitPlan(t *testing.T, on ...string) engine.LabPlan {
	t.Helper()
	in, err := engine.StandInAt("exit-1", netip.MustParsePrefix("198.51.100.0/28"))
	if err != nil {
		t.Fatal(err)
	}
	r := model.Routes{Advertised: []netip.Prefix{netip.MustParsePrefix(annexRange)}}
	for _, p := range on {
		r.Enabled = append(r.Enabled, netip.MustParsePrefix(p))
	}
	return engine.LabPlan{
		Devices:  []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"}, {Name: "phone", User: "bob@example.com"}, {Name: "exit-1", Tags: []string{"tag:exit"}, Routes: r}},
		LANs:     []model.LAN{{Name: "annex", Range: netip.MustParsePrefix(annexRange), Router: "exit-1", Machines: []model.Machine{{Name: "camera", IP: netip.MustParseAddr(cameraIP)}}}},
		Internet: &in,
	}
}

func exitNodes() []sandbox.Node {
	at := map[string]netip.Addr{"tailnet": netip.MustParseAddr("172.18.0.4")}
	exit := map[string]netip.Addr{"tailnet": at["tailnet"], "lan-annex": netip.MustParseAddr("10.30.0.254"), "internet": netip.MustParseAddr("198.51.100.14")}
	return []sandbox.Node{
		{Name: ControlName, Role: sandbox.RoleService},
		{Name: "laptop", Role: sandbox.RoleTailnetNode, Addrs: at},
		{Name: "phone", Role: sandbox.RoleTailnetNode, Addrs: at},
		{Name: "exit-1", Role: sandbox.RoleTailnetNode, Addrs: exit},
		{Name: "camera", Role: sandbox.RoleMachine, Addrs: map[string]netip.Addr{"lan-annex": netip.MustParseAddr(cameraIP)}},
		{Name: model.Internet, Role: sandbox.RoleMachine, Addrs: map[string]netip.Addr{"internet": netip.MustParseAddr(standInIP)}},
	}
}

func (s *exitLab) attach(t *testing.T, on ...string) *Lab {
	t.Helper()
	if s.chosen == nil {
		s.chosen = map[string]string{}
	}
	l, err := New(Config{Sandbox: s, Wait: engine.Wait{Bound: 200 * time.Millisecond, Poll: time.Millisecond}}).Attach(t.Context(), exitNodes(), exitPlan(t, on...))
	if err != nil {
		t.Fatal(err)
	}
	s.log = nil
	return l
}

const exitPolicy = `{"tagOwners": {"tag:exit": []}, "grants": [
	{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["tcp:443"]},
	{"src": ["alice@example.com"], "dst": ["10.0.0.0/8"], "ip": ["tcp:554"]}]}`

var both = []string{annexRange, "0.0.0.0/0"}

// The routes come first, then the policy, then the exit node's guard, and only then is
// a device told to use the exit node. Whoever the policy keeps from it is told too.
func TestTheExitNodeIsChosenLast(t *testing.T) {
	s := &exitLab{}
	l := s.attach(t, both...)
	if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err != nil {
		t.Fatal(err)
	}
	order := []int{s.at("approve-routes"), s.at("policy set"), s.at("exit-1: ip -4 -batch -"), s.at(choosing)}
	if order[0] < 0 || !slices.IsSorted(order) {
		t.Errorf("in the order %v:\n%s", order, strings.Join(s.log, "\n"))
	}
	if !slices.Equal(s.approved, []string{annexRange, "0.0.0.0/0", "::/0"}) || s.chosen["laptop"] != exitID || s.chosen["phone"] != exitID || s.ran("exit-1: tailscale debug localapi") != 0 {
		t.Errorf("%q is on, and the devices use %v", s.approved, s.chosen)
	}
	// One marker of its own for each machine, and one the other way round for the LAN's.
	if _, ops := l.Applied(); len(ops) != 4 {
		t.Errorf("added %+v", ops)
	}
	in, ok := l.Internet()
	if !ok || in.Name != model.Internet || in.IPv4.String() != standInIP || len(l.Machines()) != 1 {
		t.Errorf("the stand-in: %+v, %v, beside %+v", in, ok, l.Machines())
	}
	f, err := l.CompiledFilter(t.Context(), l.Nodes()[2])
	if err != nil || !l.Serves(f, in) || !l.Serves(f, l.Machines()[0]) {
		t.Errorf("exit-1 doesn't serve both (%v)", err)
	}
	for what, err := range map[string]error{"the route": l.ExitRouteOn(t.Context()), "the stand-in": l.Forwards(t.Context(), in), "camera": l.Forwards(t.Context(), l.Machines()[0]),
		"laptop": l.UsesExit(t.Context(), l.Nodes()[0]), "phone": l.UsesExit(t.Context(), l.Nodes()[1]), "the lab": l.StillHolds(t.Context())} {
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	// The next run tells both to use none before it changes anything.
	l = s.attach(t, both...)
	if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err != nil || s.ran(choosing) != 4 || s.at(choosing) > s.at("policy set") {
		t.Errorf("%v, and told the devices %d times:\n%s", err, s.ran(choosing), strings.Join(s.log, "\n"))
	}
}

// With its guard broken, or its ID unknown, no device is told of the exit node.
func TestNoDeviceUsesAnUnguardedExitNode(t *testing.T) {
	for says, change := range map[string]func(*exitLab){
		"node exit-1: the guard around the lab isn't whole": func(s *exitLab) { s.passes = true },
		"node exit-1's network map doesn't have its ID":     func(s *exitLab) { s.noID = true },
		"node laptop's preferences: ":                       func(s *exitLab) { s.fails = map[string]string{"debug prefs": "gone"} },
		`and says ""`:                                       func(s *exitLab) { s.deaf = true },
	} {
		s := &exitLab{}
		l := s.attach(t, both...)
		change(s)
		if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err == nil || !strings.Contains(err.Error(), says) || s.ran(choosing) != 0 && !s.deaf || s.chosen["laptop"] != "" {
			t.Errorf("%v, want %q, and the devices use %v", err, says, s.chosen)
		}
	}
}

// Each sign is waited for, and one that never comes stops the run and is named.
func TestWaitForTheExitNode(t *testing.T) {
	for late, says := range map[string]string{
		"marker":       "node exit-1: its filter doesn't show that it serves camera (10.30.0.15) yet (waited 200ms)",
		"own map":      "node exit-1: its own network map doesn't list the route 0.0.0.0/0, to internet yet (waited 200ms)",
		"reversed":     "node exit-1: its own network map doesn't list the route 10.30.0.0/24, to camera yet (waited 200ms)",
		"peer's route": "node laptop: it doesn't have exit-1's route to 0.0.0.0/0 yet (waited 200ms)",
		"kernel":       "node laptop: it doesn't send 198.51.100.2 to exit-1 yet (waited 200ms)",
	} {
		s := &exitLab{late: map[string]int{}}
		l := s.attach(t, both...)
		s.late[late] = 6
		if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err != nil {
			t.Errorf("%s: %v", late, err)
		} else if s.late[late] != 0 {
			t.Errorf("%s: the lab was ready %d looks before it was there", late, s.late[late])
		}
		s.late[late] = 1 << 30
		if _, err := l.Apply(t.Context(), []byte(exitPolicy)); !errors.Is(err, engine.ErrNotReady) || !strings.HasSuffix(err.Error(), says) {
			t.Errorf("%s, never there: %v, want %q", late, err, says)
		}
		if late != "kernel" && s.chosen["laptop"] != "" {
			t.Errorf("%s, never there, and laptop was told to use exit-1", late)
		}
	}
}

// Once tofu/ doesn't list 0.0.0.0/0, the route is off and no device uses the exit
// node. Its LAN is still served.
func TestAnExitNodeTakenOutOfTofuIsOff(t *testing.T) {
	s := &exitLab{}
	if _, err := s.attach(t, both...).Apply(t.Context(), []byte(exitPolicy)); err != nil {
		t.Fatal(err)
	}
	l := s.attach(t, annexRange)
	if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.approved, []string{annexRange}) || s.chosen["laptop"] != "" || s.chosen["phone"] != "" {
		t.Errorf("%q is on, and the devices use %v", s.approved, s.chosen)
	}
	in, _ := l.Internet()
	f, err := l.CompiledFilter(t.Context(), l.Nodes()[2])
	if err != nil || l.Serves(f, in) || !l.Serves(f, l.Machines()[0]) {
		t.Errorf("exit-1 serves the stand-in, or not camera (%v)", err)
	}
	for says, err := range map[string]error{
		"node exit-1: its own network map doesn't list 0.0.0.0/0": l.ExitRouteOn(t.Context()),
		"the lab has no route to internet through exit-1":         l.Forwards(t.Context(), in),
		"the lab's exit node isn't on":                            l.UsesExit(t.Context(), l.Nodes()[0]),
	} {
		if err == nil || err.Error() != says {
			t.Errorf("%v, want %q", err, says)
		}
	}
	if err := errors.Join(l.StillHolds(t.Context()), l.Forwards(t.Context(), l.Machines()[0])); err != nil {
		t.Error(err)
	}
}

// Whatever another process does to the exit node, a run notices. The markers are all
// still there when a route is turned off, so they alone wouldn't show it.
func TestStillHoldsNeedsTheExitNode(t *testing.T) {
	for name, c := range map[string]struct {
		change      func(*exitLab)
		says        string
		in, machine bool // whether Forwards still answers for them
	}{
		"nothing":            {func(*exitLab) {}, "", true, true},
		"its LAN's is off":   {func(s *exitLab) { s.approved = []string{"0.0.0.0/0", "::/0"} }, "node exit-1 no longer serves camera", true, false},
		"its route is off":   {func(s *exitLab) { s.approved = []string{annexRange} }, "node exit-1 no longer serves internet", false, true},
		"both are off":       {func(s *exitLab) { s.approved = nil }, "node exit-1 no longer serves camera", false, false},
		"no guard":           {func(s *exitLab) { s.passes = true }, "node exit-1: the guard", false, false},
		"laptop uses none":   {func(s *exitLab) { s.chosen["laptop"] = "" }, `node laptop no longer uses this run's exit node: node laptop is told to use the exit node "", and the lab's is "nExit1"`, true, true},
		"phone uses another": {func(s *exitLab) { s.chosen["phone"] = "nOther" }, "node phone no longer uses this run's exit node", true, true},
		"nobody can say":     {func(s *exitLab) { s.fails = map[string]string{"debug prefs": "gone"} }, "node laptop no longer uses", true, true},
	} {
		s := &exitLab{}
		l := s.attach(t, both...)
		if _, err := l.Apply(t.Context(), []byte(exitPolicy)); err != nil {
			t.Fatal(err)
		}
		c.change(s)
		if err := l.StillHolds(t.Context()); (err == nil) != (c.says == "") || err != nil && !strings.HasPrefix(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
		in, _ := l.Internet()
		if err := l.Forwards(t.Context(), in); (err == nil) != c.in {
			t.Errorf("%s: the way to the stand-in: %v", name, err)
		}
		if err := l.Forwards(t.Context(), l.Machines()[0]); (err == nil) != c.machine {
			t.Errorf("%s: the way to camera: %v", name, err)
		}
	}
}

// A lab that came up with an exit node is taken for nothing less later, and one that
// came up without isn't taken for one that has it.
func TestAttachChecksTheStandIn(t *testing.T) {
	other := exitPlan(t, both...)
	in, err := engine.StandInAt("exit-1", netip.MustParsePrefix("203.0.113.0/28"))
	if err != nil {
		t.Fatal(err)
	}
	other.Internet = &in
	none := exitPlan(t, annexRange)
	none.Internet = nil
	nodes := exitNodes()
	for name, c := range map[string]struct {
		s     *exitLab
		nodes []sandbox.Node
		plan  engine.LabPlan
		says  string
	}{
		"as it was":        {&exitLab{}, nodes, exitPlan(t, both...), ""},
		"no stand-in":      {&exitLab{}, nodes[:5], exitPlan(t, both...), "the lab has no stand-in for the internet"},
		"on another block": {&exitLab{}, nodes, other, "the lab's stand-in for the internet is at 198.51.100.2, and the plan has it at 203.0.113.2"},
		"a plan without":   {&exitLab{}, nodes, none, "has a machine internet the plan doesn't"},
		"no guard":         {&exitLab{passes: true}, nodes, exitPlan(t, both...), "node exit-1: the guard"},
	} {
		_, err := New(Config{Sandbox: c.s}).Attach(t.Context(), c.nodes, c.plan)
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

func TestThePlanOfAnExitNode(t *testing.T) {
	for says, change := range map[string]func(*engine.LabPlan){
		"the exit node exit-1 isn't in the plan":  func(p *engine.LabPlan) { p.Devices, p.LANs = p.Devices[:2], nil },
		"internet is the name of the lab's stand": func(p *engine.LabPlan) { p.LANs[0].Machines[0].Name = model.Internet },
		"has something else called that":          func(p *engine.LabPlan) { p.Devices[0].Name = model.Internet },
	} {
		p := exitPlan(t)
		if err := checkPlan(p); err != nil {
			t.Fatal(err)
		}
		change(&p)
		if err := checkPlan(p); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%v, want %q", err, says)
		}
	}
	// It offers its route from the start, on or not, beside the LANs' own.
	join := strings.Join(joinArgs(exitPlan(t).Devices[2], true, true), " ")
	if !strings.HasSuffix(join, "--accept-routes=true --timeout=1m0s --advertise-routes=10.30.0.0/24 --advertise-exit-node") {
		t.Errorf("exit-1 joins with %s", join)
	}
	// A lab without one says so.
	l := &Lab{}
	if _, ok := l.Internet(); ok || l.ExitRouteOn(t.Context()) == nil {
		t.Error("a lab without an exit node has one")
	}
}
