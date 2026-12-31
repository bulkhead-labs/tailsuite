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

// lanLab is a control plane, laptop, and office-router with printer behind it.
// The nodes show what headscale 0.29.6 was seen to give them (0069), so it's about
// what the engine asks for, waits for and says, and never evidence of what
// headscale does: TestLANsOnHeadscale has the real one.
type lanLab struct {
	sandbox.Sandbox // what it doesn't script isn't called
	mu              sync.Mutex
	log             []string
	networks        []string
	specs           []sandbox.NodeSpec
	advertised      []string // office-router's, as headscale knows them
	approved        []string
	grants          []policy.Grant
	// late are things that take this many more looks to be there: the filter, the
	// netmap and the kernel, or a route, though it's approved.
	late map[string]int
	// fails is how a command that starts with this one fails, by its words.
	fails map[string]string
	// noForwarding is a router whose kernel passes nothing on.
	noForwarding bool
	// noLAN is why Docker makes no network for a LAN.
	noLAN error
	torn  int // how often the lab was torn down
}

const (
	laptopIP, routerIP = "100.64.0.1", "100.64.0.2"
	officeRange        = "10.20.0.0/24"
)

func (s *lanLab) RunID() string { return "0a1b2c3d" }

func (s *lanLab) CreateNetwork(_ context.Context, spec sandbox.NetworkSpec) (sandbox.Network, error) {
	s.networks = append(s.networks, spec.Name)
	if spec.Range.IsValid() && s.noLAN != nil {
		return sandbox.Network{}, s.noLAN
	}
	return sandbox.Network{Name: spec.Name}, nil
}

func (s *lanLab) Teardown(context.Context) error { s.torn++; return nil }

func (s *lanLab) StartNode(_ context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	s.specs = append(s.specs, spec)
	return lanNode(spec.Name, spec.Role), nil
}

func lanNode(name string, role sandbox.Role) sandbox.Node {
	n := sandbox.Node{Name: name, Role: role, Addrs: map[string]netip.Addr{"tailnet": netip.MustParseAddr("172.18.0.4")}}
	if name == "office-router" {
		n.Addrs["lan-office"] = netip.MustParseAddr("10.20.0.254")
	}
	return n
}

// yet says whether something that comes late is there by now. It's one look.
func (s *lanLab) yet(what string) bool {
	if s.late[what] > 0 {
		s.late[what]--
		return false
	}
	return true
}

// on are the approved routes that have taken effect.
func (s *lanLab) on() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range s.approved {
		if slices.Contains(s.advertised, r) && s.yet(r) {
			out = append(out, netip.MustParsePrefix(r))
		}
	}
	return out
}

func (s *lanLab) netmap(node string) string {
	on := s.on()
	source := map[string]string{"*": "100.64.0.0/10", "alice@example.com": laptopIP, engine.MarkerSource: "192.0.2.77"}
	var rules, routes []string
	for _, g := range s.grants {
		port := strings.TrimPrefix(g.IP[0], "tcp:")
		if port == "*" {
			port = "0"
		}
		dst := g.Dst[0]
		if p, err := netip.ParsePrefix(dst); err != nil {
			if a, err := netip.ParseAddr(dst); err == nil {
				dst = netip.PrefixFrom(a, 32).String()
			}
		} else {
			dst = p.String()
		}
		if dst != "*" {
			to := slices.DeleteFunc(slices.Clone(on), func(r netip.Prefix) bool { return !r.Overlaps(netip.MustParsePrefix(dst)) })
			if node != "office-router" {
				for _, r := range to {
					if g.Src[0] != engine.MarkerSource {
						routes = append(routes, `"`+r.String()+`"`)
					}
				}
				continue
			}
			if len(to) == 0 || !s.yet("filter") {
				continue
			}
		}
		rules = append(rules, fmt.Sprintf(`{"SrcIPs": [%q], "IPProto": [6], "DstPorts": [{"IP": %q, "Ports": {"First": %s, "Last": %s}}]}`, source[g.Src[0]], dst, port, port))
	}
	if !s.yet("netmap") {
		routes = nil
	}
	self, peer, own := laptopIP, routerIP, append([]string{`"` + routerIP + `/32"`}, routes...)
	if node == "office-router" {
		self, peer, own = routerIP, laptopIP, []string{`"` + laptopIP + `/32"`}
	}
	return fmt.Sprintf(`{"SelfNode": {"Addresses": ["%s/32"], "HomeDERP": 999}, "PacketFilterRules": [%s],
		"Peers": [{"Addresses": ["%s/32"], "AllowedIPs": [%s], "Online": true, "HomeDERP": 999}]}`, self, strings.Join(rules, ","), peer, strings.Join(own, ","))
}

func (s *lanLab) Exec(_ context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	s.mu.Lock() // the engine asks every device at once
	defer s.mu.Unlock()
	var in []byte
	if spec.Stdin != nil {
		in, _ = io.ReadAll(spec.Stdin)
	}
	cmd := strings.Join(spec.Cmd, " ")
	s.log = append(s.log, n.Name+": "+cmd)
	for start, words := range s.fails {
		if strings.HasPrefix(cmd, start) {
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
	case strings.HasPrefix(cmd, "headscale users create"):
		return say(`{"id": "1"}`)
	case cmd == "headscale nodes list -o json":
		known := s.advertised
		if !s.yet("advertised") {
			known = nil
		}
		b, err := json.Marshal([]map[string]any{{"id": "1", "given_name": "laptop"}, {"id": "2", "given_name": "office-router", "available_routes": known, "approved_routes": s.approved}})
		if err != nil {
			return -1, err
		}
		return say(string(b))
	case strings.HasPrefix(cmd, "headscale nodes approve-routes --identifier 2 --routes "):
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
	case cmd == "ip -batch -" && strings.HasPrefix(string(in), "route get "):
		if !s.yet("kernel") {
			_, _ = io.WriteString(spec.Stderr, "RTNETLINK answers: Network unreachable\nCommand failed -:1\n")
			return 1, nil
		}
		return say(strings.ReplaceAll(strings.ReplaceAll(string(in), "route get ", ""), "\n", " dev tailscale0 table 52 src "+laptopIP+" uid 0 \n    cache \n"))
	}
	return s.kernel(n.Name == "office-router", cmd, spec)
}

// kernel answers the guard's questions, as the kernels do with it in place.
func (s *lanLab) kernel(router bool, cmd string, spec sandbox.ExecSpec) (int, error) {
	out, ok := map[string]string{
		"ip -batch -":        "",
		"ip -o -4 addr show": "5: eth0    inet 172.18.0.4/16 brd 172.18.255.255 scope global eth0\n",
		"ip -o -d link show": "5: eth0@if6: <UP> mtu 1500 \\    macvlan mode bridge addrgenmode eui64\n",
		"ip -4 -batch -":     "0:	from all lookup local\n100:	from all iif tailscale0 lookup 171\n102:	from all to 172.18.0.0/16 lookup main\n32766:	from all lookup main\nunreachable default table 171 \nthrow 10.20.0.0/24 metric 4096 \nthrow 100.64.0.0/10 metric 4096 \n",
	}[cmd]
	if router {
		more := map[string]string{
			"ip -o -4 addr show":            "7: eth7    inet 10.20.0.254/24 brd 10.20.0.255 scope global eth7\n",
			"ip -o -d link show":            "7: eth7@if8: <UP> mtu 1500 \\    macvlan mode bridge addrgenmode eui64\n",
			"ip -4 -batch -":                "101:	from all to 10.20.0.0/24 lookup 171\n10.20.0.0/24 dev eth7 table 171 scope link src 10.20.0.254 \n",
			"ip route get 10.20.0.253":      "10.20.0.253 dev eth7 table 171 src 10.20.0.254 uid 0 \n",
			"ip route get 10.20.0.253 from": "10.20.0.253 from 100.100.100.100 dev eth7 table 171 \n",
		}
		key := cmd
		if strings.HasPrefix(cmd, "ip route get 10.20.0.253 from ") && !s.noForwarding {
			key = "ip route get 10.20.0.253 from"
		}
		if m, has := more[key]; has {
			out, ok = out+m, true
		}
	}
	switch {
	case ok:
		_, err := io.WriteString(spec.Stdout, out)
		return 0, err
	case strings.HasPrefix(cmd, "ip route get "):
		_, err := io.WriteString(spec.Stderr, "RTNETLINK answers: Network unreachable\n")
		return 2, err
	}
	return -1, fmt.Errorf("not scripted: %s", cmd)
}

// ran is how many commands started like this.
func (s *lanLab) ran(command string) int {
	n := 0
	for _, l := range s.log {
		if strings.Contains(l, command) {
			n++
		}
	}
	return n
}

// lanPlan is the lab with these routes of office-router, and those of them that
// tofu/ turns on. far is on a second LAN, inside a wider route alone.
func lanPlan(advertised, enabled []string, far bool) engine.LabPlan {
	prefixes := func(ss []string) (out []netip.Prefix) {
		for _, r := range ss {
			out = append(out, netip.MustParsePrefix(r))
		}
		return out
	}
	p := engine.LabPlan{
		Devices: []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"},
			{Name: "office-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: prefixes(advertised), Enabled: prefixes(enabled)}}},
		LANs: []model.LAN{{Name: "office", Range: netip.MustParsePrefix(officeRange), Router: "office-router",
			Machines: []model.Machine{{Name: "printer", IP: netip.MustParseAddr("10.20.0.15")}}}},
	}
	if far {
		p.LANs[0].Machines = append(p.LANs[0].Machines, model.Machine{Name: "far", IP: netip.MustParseAddr("10.20.0.200")})
	}
	return p
}

func (s *lanLab) attach(t *testing.T, plan engine.LabPlan) *Lab {
	t.Helper()
	nodes := []sandbox.Node{{Name: ControlName, Role: sandbox.RoleService}}
	for _, d := range plan.Devices {
		nodes = append(nodes, lanNode(d.Name, sandbox.RoleTailnetNode))
	}
	for _, l := range plan.LANs {
		for _, m := range l.Machines {
			nodes = append(nodes, sandbox.Node{Name: m.Name, Role: sandbox.RoleMachine})
		}
	}
	l, err := New(Config{Sandbox: s, Wait: engine.Wait{Bound: 200 * time.Millisecond, Poll: time.Millisecond}}).Attach(t.Context(), nodes, plan)
	if err != nil {
		t.Fatal(err)
	}
	s.log = nil
	return l
}

const officePolicy = `{"tagOwners": {"tag:router": []}, "grants": [{"src": ["alice@example.com"], "dst": ["10.0.0.0/8"], "ip": ["tcp:9100"]}]}`

// Nothing is probed before each router's filter has the marker of each of its
// machines, and each device that may reach one has the route in its map and its
// kernel. What isn't there in time stops the run, and says what's missing where.
func TestWaitForRoutes(t *testing.T) {
	office := []string{officeRange}
	wide := []string{"10.20.0.0/25", officeRange} // the narrower holds printer, and only the wider holds far
	for name, c := range map[string]struct {
		late string
		plan engine.LabPlan
		says string
	}{
		"headscale doesn't know the route": {"advertised", lanPlan(office, office, false), "node office-router: headscale doesn't know yet that it advertises 10.20.0.0/24 (waited 200ms)"},
		"the filter":                       {"filter", lanPlan(office, office, false), "node office-router: its filter doesn't show that it serves printer (10.20.0.15) yet (waited 200ms)"},
		"the netmap":                       {"netmap", lanPlan(office, office, false), "node laptop: it doesn't have office-router's route to 10.20.0.0/24 yet (waited 200ms)"},
		"the kernel":                       {"kernel", lanPlan(office, office, false), "node laptop: it doesn't send 10.20.0.15 to office-router yet (waited 200ms)"},
		// printer's marker is there, and so is every rule that overlaps its route.
		"a route around another": {officeRange, lanPlan(wide, wide, true), "node office-router: its filter doesn't show that it serves far (10.20.0.200) yet (waited 200ms)"},
	} {
		s := &lanLab{advertised: wide, late: map[string]int{}}
		if len(c.plan.Devices[1].Routes.Advertised) == 1 {
			s.advertised = office
		}
		l := s.attach(t, c.plan)
		s.late[c.late] = 6
		if _, err := l.Apply(t.Context(), []byte(officePolicy)); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if s.late[c.late] != 0 {
			t.Errorf("%s: the lab was ready %d looks before it was there", name, s.late[c.late])
		}
		s.approved, s.late[c.late] = nil, 1<<30
		if _, err := l.Apply(t.Context(), []byte(officePolicy)); !errors.Is(err, engine.ErrNotReady) || !strings.HasSuffix(err.Error(), c.says) {
			t.Errorf("%s, never there: %v, want %q", name, err, c.says)
		}
	}

	// With only the narrower route on, nobody waits for far, and nothing says that
	// it's served, though the filter has a rule for a range with it in.
	s := &lanLab{advertised: wide}
	l := s.attach(t, lanPlan(wide, wide[:1], true))
	if _, err := l.Apply(t.Context(), []byte(officePolicy)); err != nil {
		t.Fatal(err)
	}
	f, err := l.CompiledFilter(t.Context(), l.Nodes()[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range l.Machines() {
		if got := l.Serves(f, m); got != (m.Name == "printer") {
			t.Errorf("office-router serves %s: %v", m.Name, got)
		}
		if !f.Admits(l.Nodes()[0].IPv4, 6, 9100, m.IPv4) {
			t.Errorf("the filter has no rule for %s, so this shows nothing", m.Name)
		}
	}
	// Another node's filter never says it, whatever is in it.
	if f, err = l.CompiledFilter(t.Context(), l.Nodes()[0]); err != nil || l.Serves(f, l.Machines()[0]) {
		t.Errorf("laptop's filter says that it serves printer (%v)", err)
	}
}

func TestAFailedApprovalStopsTheLab(t *testing.T) {
	office := []string{officeRange}
	s := &lanLab{advertised: office, fails: map[string]string{"headscale nodes approve-routes": "a synthetic failure"}}
	_, err := s.attach(t, lanPlan(office, office, false)).Apply(t.Context(), []byte(officePolicy))
	if err == nil || !strings.HasPrefix(err.Error(), "headscale: turning on the routes of office-router: ") || !strings.HasSuffix(err.Error(), "a synthetic failure") || s.ran("policy set") != 0 {
		t.Errorf("%v, and the policy was set %d times", err, s.ran("policy set"))
	}
}

// Each run turns the routes on and off to match tofu/, before it sets the policy,
// and asks for no change when there's none.
func TestARouteTakenOutOfTofuIsOff(t *testing.T) {
	office := []string{officeRange}
	s := &lanLab{advertised: office}
	for _, c := range []struct {
		enabled []string
		calls   int
		served  bool
	}{{office, 1, true}, {office, 0, true}, {nil, 1, false}, {nil, 0, false}, {office, 1, true}} {
		l := s.attach(t, lanPlan(office, c.enabled, false))
		applied, err := l.Apply(t.Context(), []byte(officePolicy))
		if err != nil || !slices.Equal(s.approved, c.enabled) || s.ran("approve-routes") != c.calls {
			t.Errorf("with %q in tofu/: %v, and %q is on after %d calls", c.enabled, err, s.approved, s.ran("approve-routes"))
		}
		is := func(what string) int {
			return slices.IndexFunc(s.log, func(l string) bool { return strings.Contains(l, what) })
		}
		if c.calls > 0 && is("approve-routes") > is("policy set") {
			t.Errorf("the policy was set before the routes: %q", s.log)
		}
		f, err := l.CompiledFilter(t.Context(), l.Nodes()[1])
		if err != nil || l.Serves(f, l.Machines()[0]) != c.served || strings.Contains(string(applied), `"10.20.0.15"`) != c.served {
			t.Errorf("with %q in tofu/, printer is served: %v (%v)\n%s", c.enabled, !c.served, err, applied)
		}
	}
}

// What another process does to a route shows in the machine's marker alone: every
// node still has today's.
func TestStillHoldsNeedsMachineMarkers(t *testing.T) {
	office := []string{officeRange}
	for name, c := range map[string]struct {
		change func(*lanLab)
		says   string
	}{
		"nothing":               {func(*lanLab) {}, ""},
		"its route is off":      {func(s *lanLab) { s.approved = nil }, "node office-router no longer serves printer under this run's policy: another process turned its route off"},
		"another marker for it": {func(s *lanLab) { s.grants[len(s.grants)-1].IP = []string{"tcp:41000"} }, "node office-router no longer serves printer"},
		"no forwarding":         {func(s *lanLab) { s.noForwarding = true }, "node office-router doesn't pass traffic from the tailnet on to the LAN office"},
		"no kernel to ask":      {func(s *lanLab) { s.fails = map[string]string{"ip ": "gone"} }, "node office-router: "},
	} {
		s := &lanLab{advertised: office}
		l := s.attach(t, lanPlan(office, office, false))
		if _, err := l.Apply(t.Context(), []byte(officePolicy)); err != nil {
			t.Fatal(err)
		}
		c.change(s)
		if err := l.StillHolds(t.Context()); (err == nil) != (c.says == "") || err != nil && !strings.HasPrefix(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

// A lab that came up with a LAN is taken for nothing less later.
func TestAttachChecksTheLANs(t *testing.T) {
	office := []string{officeRange}
	plan := lanPlan(office, office, false)
	nodes := []sandbox.Node{{Name: ControlName, Role: sandbox.RoleService}, lanNode("laptop", sandbox.RoleTailnetNode), lanNode("office-router", sandbox.RoleTailnetNode), {Name: "printer", Role: sandbox.RoleMachine}}
	for name, c := range map[string]struct {
		s     *lanLab
		nodes []sandbox.Node
		says  string
	}{
		"as it was":             {&lanLab{}, nodes, ""},
		"no guard":              {&lanLab{noForwarding: true}, nodes, "headscale: node office-router doesn't pass traffic"},
		"no machine":            {&lanLab{}, nodes[:3], "the lab has no machine printer on the LAN office"},
		"another machine":       {&lanLab{}, append(slices.Clone(nodes), sandbox.Node{Name: "fax", Role: sandbox.RoleMachine}), "the lab has a machine fax the plan doesn't"},
		"a router that's gone":  {&lanLab{fails: map[string]string{"tailscale debug netmap": "not running"}}, nodes, "not running"},
		"a device in its place": {&lanLab{}, append(slices.Clone(nodes[:3]), sandbox.Node{Name: "printer", Role: sandbox.RoleTailnetNode}), "has a node printer the plan doesn't"},
	} {
		_, err := New(Config{Sandbox: c.s}).Attach(t.Context(), c.nodes, plan)
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

// A lab with no routes starts and gets its policy as if there were no LANs: the
// same flags, networks and marker, and no question about any of it. One with a
// LAN makes it first, and guards every device before one joins.
func TestALabWithoutRoutesIsUnchanged(t *testing.T) {
	const joins = "tailscale up --login-server=https://tailsuite-headscale --auth-key=file:/dev/stdin --hostname=laptop --accept-dns=false --accept-routes="
	started := func(plan engine.LabPlan) (*lanLab, string) {
		// A key is the first thing a join asks for.
		s := &lanLab{fails: map[string]string{"headscale preauthkeys create": "stop here"}}
		if err := (&Lab{sb: s, wait: DefaultWait}).start(t.Context(), plan, []byte("agent")); err == nil || !strings.Contains(err.Error(), "stop here") {
			t.Fatal(err)
		}
		return s, strings.Join(joinArgs(plan.Devices[0], plan.HasRoutes(), false), " ")
	}
	with := lanPlan([]string{officeRange}, nil, false)
	bare := engine.LabPlan{Devices: []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"}, {Name: "office-router", Tags: []string{"tag:router"}}}}

	s, join := started(bare)
	if !slices.Equal(s.networks, []string{"tailnet"}) || len(s.specs) != 3 || s.ran(": ip ") != 0 || join != joins+"false --timeout=1m0s" {
		t.Errorf("networks %q, %d nodes, joined with %s, after\n%s", s.networks, len(s.specs), join, strings.Join(s.log, "\n"))
	}
	for _, n := range s.specs {
		if n.Forward || n.Addrs != nil || len(n.Networks) != 1 || n.Role == sandbox.RoleMachine {
			t.Errorf("%s: %+v", n.Name, n)
		}
	}
	s = &lanLab{}
	l := s.attach(t, bare)
	if _, err := l.Apply(t.Context(), []byte(officePolicy)); err != nil {
		t.Fatal(err)
	}
	if _, ops := l.Applied(); len(ops) != 1 || ops[0].Note != engine.MarkerNote || s.ran("nodes") != 0 || s.ran(": ip ") != 0 {
		t.Errorf("added %+v, and ran\n%s", ops, strings.Join(s.log, "\n"))
	}
	if err := l.StillHolds(t.Context()); err != nil || s.ran(": ip ") != 0 {
		t.Errorf("%v, and ran\n%s", err, strings.Join(s.log, "\n"))
	}

	s, join = started(with)
	if !slices.Equal(s.networks, []string{"lan-office", "tailnet"}) || len(s.specs) != 4 || join != joins+"true --timeout=1m0s" ||
		!strings.HasSuffix(strings.Join(joinArgs(with.Devices[1], true, false), " "), "--accept-routes=true --timeout=1m0s --advertise-routes=10.20.0.0/24") {
		t.Errorf("with a LAN: networks %q, %d nodes, joined with %s", s.networks, len(s.specs), join)
	}
	first := slices.IndexFunc(s.log, func(l string) bool { return strings.Contains(l, "preauthkeys") })
	guarded := strings.Join(s.log[:first], "\n")
	if !strings.Contains(guarded, "laptop: ip -batch -") || !strings.Contains(guarded, "office-router: ip -batch -") {
		t.Errorf("a device was to join before each had its guard:\n%s", strings.Join(s.log, "\n"))
	}
}

// Where Docker can't make a LAN, the lab stops there with Docker's words. It isn't
// tried in another way, and nothing is left behind.
func TestNoLANNoLab(t *testing.T) {
	s := &lanLab{noLAN: errors.New("a synthetic refusal")}
	_, err := New(Config{Sandbox: s, Agent: []byte("agent")}).Start(t.Context(), lanPlan(nil, nil, false), lower(t, officePolicy))
	if !errors.Is(err, s.noLAN) || !slices.Equal(s.networks, []string{"lan-office"}) || len(s.specs) != 0 || s.torn != 1 {
		t.Errorf("%v, after the networks %q and %d nodes, torn down %d times", err, s.networks, len(s.specs), s.torn)
	}
}

// Nothing starts for a LAN whose router isn't in the lab.
func TestALANNeedsItsRouter(t *testing.T) {
	plan, s := lanPlan(nil, nil, false), &lanLab{}
	plan.LANs[0].Router = "nobody"
	if _, err := New(Config{Sandbox: s, Agent: []byte("agent")}).Start(t.Context(), plan, lower(t, officePolicy)); err == nil || !strings.Contains(err.Error(), "the router of the LAN office, nobody, isn't in the plan") || len(s.networks)+len(s.specs) != 0 {
		t.Errorf("%v, after starting %q %+v", err, s.networks, s.specs)
	}
}
