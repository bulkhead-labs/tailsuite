package tailscale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// routedLab is laptop, office-router with printer behind it, and spare-router, which
// has a route and no LAN. The nodes show what headscale's captures of Tailscale have
// (0070), so it's about what the engine asks for, waits for and says.
type routedLab struct {
	fakeSandbox
	kernels
	file string // the policy that OpenTofu applied

	mu  sync.Mutex
	log []string // the commands, and who ran them
	// lacks are what the nodes don't show, though they should.
	lacks map[string]bool
	looks int // how often office-router's network map was read
	// late is how many of those looks lack it too.
	late int
}

const routedPolicy = `{
	"tagOwners": {"tag:router": []},
	"grants": [{"src": ["alice@example.com"], "dst": ["10.0.0.0/8"], "ip": ["tcp:9100"]}],
}`

func routedPlan() engine.LabPlan {
	office, spare := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, []netip.Prefix{netip.MustParsePrefix("10.40.0.0/24")}
	return engine.LabPlan{
		Devices: []engine.PlanDevice{
			{Name: "laptop", User: "alice@example.com"},
			{Name: "office-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: office, Enabled: office}},
			{Name: "spare-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: spare, Enabled: spare}},
		},
		LANs: []model.LAN{{Name: "office", Range: office[0], Router: "office-router", Machines: []model.Machine{{Name: "printer", IP: netip.MustParseAddr("10.20.0.15")}}}},
	}
}

func newRoutedLab(t *testing.T) *routedLab {
	r := &routedLab{file: filepath.Join(t.TempDir(), "applied.hujson"), lacks: map[string]bool{}}
	r.runID, r.exec = "0123abcd", r.answer
	return r
}

func (r *routedLab) answer(ctx context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	if spec.Cmd[0] == control.AgentPath {
		return 0, agent.New(n.Name).Serve(ctx, spec.Stdin, spec.Stdout)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cmd := strings.Join(spec.Cmd, " ")
	r.log = append(r.log, n.Name+": "+cmd)
	switch {
	case spec.Cmd[0] == "ip":
		return r.kernels.answer(n, spec)
	case strings.HasPrefix(cmd, "tailscale up "), strings.HasPrefix(cmd, "cat /sys/class/net/"):
		return 0, nil
	case cmd == "tailscale debug netmap":
		out, err := r.netmap(n.Name)
		if err == nil {
			_, err = io.WriteString(spec.Stdout, out)
		}
		return 0, err
	}
	return -1, fmt.Errorf("not scripted: %s", cmd)
}

func (r *routedLab) netmap(node string) (string, error) {
	addr := map[string]string{"laptop": "100.64.0.1/32", "office-router": "100.64.0.2/32", "spare-router": "100.64.0.3/32"}
	route := map[string]string{"office-router": "10.20.0.0/24", "spare-router": "10.40.0.0/24"}
	b, err := os.ReadFile(r.file)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf(`{"SelfNode": {"Addresses": [%q], "HomeDERP": 999}}`, addr[node]), nil
	}
	f, perr := policy.Parse(b)
	if err := errors.Join(err, perr); err != nil {
		return "", err
	}
	late := false
	if node == "office-router" {
		r.looks++
		late = r.looks <= r.late
	}
	lacks := func(what string) bool { return r.lacks[what] || late }
	var rules []string
	for _, g := range f.Policy.Grants {
		src, port := "192.0.2.77", strings.TrimPrefix(g.IP[0], "tcp:")
		if g.Src[0] != engine.MarkerSource {
			src = "100.64.0.1"
		}
		to := g.Dst[0]
		if marker := to == "10.20.0.15"; to != "*" && (route[node] == "" || marker && (node != "office-router" || lacks("marker"))) {
			continue
		}
		rules = append(rules, fmt.Sprintf(`{"SrcIPs": [%q], "IPProto": [6], "DstPorts": [{"IP": %q, "Ports": {"First": %s, "Last": %s}}]}`, src, to, port, port))
	}
	routed := func(of string, lacks bool) string {
		if route[of] == "" || lacks {
			return fmt.Sprintf("%q", addr[of])
		}
		return fmt.Sprintf("%q, %q", addr[of], route[of])
	}
	var peers []string
	for _, of := range slices.Sorted(maps.Keys(addr)) {
		if of != node && (of == "laptop" || node == "laptop") {
			peers = append(peers, fmt.Sprintf(`{"Addresses": [%q], "AllowedIPs": [%s], "Online": true, "HomeDERP": 999}`, addr[of], routed(of, r.lacks["laptop's route"])))
		}
	}
	return fmt.Sprintf(`{"SelfNode": {"Addresses": [%q], "AllowedIPs": [%s], "HomeDERP": 999}, "PacketFilterRules": [%s], "Peers": [%s]}`,
		addr[node], routed(node, lacks("own route")), strings.Join(rules, ","), strings.Join(peers, ",")), nil
}

// start brings the lab up as a run does, but for the API, the nodes and OpenTofu.
func (r *routedLab) start(t *testing.T, plan engine.LabPlan, bound time.Duration) (*Lab, error) {
	t.Helper()
	api, url := newStartAPI(t)
	for i, d := range plan.Devices {
		api.devices = append(api.devices, Device{NodeID: "n-" + d.Name, Addresses: []string{fmt.Sprintf("100.64.0.%d", i+1)}, Tags: tagsFor(d)})
	}
	script := filepath.Join(t.TempDir(), "tofu")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncp ../policy.hujson '"+r.file+"'\n"), 0o700); err != nil { //nolint:gosec // G306: it has to run
		t.Fatal(err)
	}
	e := New(Config{Sandbox: r, Agent: []byte("agent"), Org: OAuthClient{ID: "org-id", Secret: "org-secret"}, BaseURL: url, Tofu: script,
		ProjectDir: writeProjectWith(t, "devices = {}\n", routedPolicy), Wait: engine.Wait{Bound: bound, Poll: time.Millisecond}})
	l, err := e.Start(t.Context(), plan, lower(t, routedPolicy))
	if err != nil {
		return nil, err
	}
	return l.(*Lab), nil
}

// The LAN comes up before the lab's own network, and every device has the guard and
// the lab's name server before one joins: also the router whose route leads to no LAN,
// and the device with no route.
func TestStartWithRoutes(t *testing.T) {
	r := newRoutedLab(t)
	r.late = 3
	l, err := r.start(t, routedPlan(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.networks) != 2 || r.networks[0].Name != "lan-office" || r.networks[0].Internet || r.networks[1].Name != labNetwork || !r.networks[1].Internet {
		t.Errorf("networks: %+v", r.networks)
	}
	var names []string
	for _, n := range r.nodeSpecs {
		names = append(names, n.Name)
		if n.Role == "" && (n.Resolver != netip.MustParseAddr("172.18.0.3") || n.Forward != (n.Name == "office-router")) {
			t.Errorf("%s asks %s for names, and forwards: %v", n.Name, n.Resolver, n.Forward)
		}
	}
	if want := []string{"printer", ResolverName, "laptop", "office-router", "spare-router"}; !slices.Equal(names, want) {
		t.Errorf("started %q, want %q", names, want)
	}
	const up = "tailscale up --auth-key=file:/dev/stdin --hostname="
	first := slices.IndexFunc(r.log, func(c string) bool { return strings.Contains(c, up) })
	for name, routes := range map[string]string{"laptop": "", "office-router": " --advertise-routes=10.20.0.0/24", "spare-router": " --advertise-routes=10.40.0.0/24"} {
		if want := name + ": " + up + name + " --accept-dns=false --accept-routes=true --timeout=1m30s" + routes; !slices.Contains(r.log, want) {
			t.Errorf("nobody ran %q", want)
		}
		if i := slices.Index(r.log, name+": ip -batch -"); i < 0 || i > first {
			t.Errorf("%s had no guard before a device joined", name)
		}
		for _, rule := range []string{"rule add pref 100 iif tailscale0 lookup 171", "route replace throw 10.20.0.0/24 metric 4096"} {
			if !slices.Contains(r.given[name], rule) {
				t.Errorf("%s's guard lacks %q", name, rule)
			}
		}
	}

	applied, err := os.ReadFile(r.file)
	if err != nil {
		t.Fatal(err)
	}
	if l.MachineMarker() == 0 || l.MachineMarker() == l.Marker() || !strings.Contains(string(applied), fmt.Sprintf(`"dst":["10.20.0.15"],"ip":["tcp:%d"]`, l.MachineMarker())) {
		t.Errorf("printer's marker is on %d, the filter's on %d, and OpenTofu applied\n%s", l.MachineMarker(), l.Marker(), applied)
	}
	if r.looks <= r.late {
		t.Errorf("the lab was ready after %d looks, and the first %d lacked printer's marker and route", r.looks, r.late)
	}
	if m := l.Machines(); len(m) != 1 || m[0].Name != "printer" || m[0].Router != "office-router" {
		t.Errorf("machines: %+v", m)
	}
}

// signs are what each has to be there for a machine's router to count as serving it,
// and what's said without it.
var signs = map[string]string{
	"marker":    "its filter doesn't show that it serves printer (10.20.0.15)",
	"own route": "its own network map doesn't list the route 10.20.0.0/24, to printer",
}

func TestTheLabIsntReadyWithout(t *testing.T) {
	for what, says := range signs {
		r := newRoutedLab(t)
		r.lacks[what] = true
		if _, err := r.start(t, routedPlan(), 50*time.Millisecond); !errors.Is(err, engine.ErrNotReady) || !strings.Contains(err.Error(), "node office-router: "+says+" yet") {
			t.Errorf("without its %s: %v", what, err)
		}
	}
	r := newRoutedLab(t)
	r.lacks["laptop's route"] = true
	if _, err := r.start(t, routedPlan(), 50*time.Millisecond); !errors.Is(err, engine.ErrNotReady) || !strings.Contains(err.Error(), "node laptop: it doesn't have office-router's route to 10.20.0.0/24 yet") {
		t.Errorf("without laptop's route: %v", err)
	}
}

// A lab that's up is held to the same, by the run that started it and by one that
// attaches: before a deny (Serves, Forwards) and after a run (StillHolds).
func TestARouterHasToServe(t *testing.T) {
	r := newRoutedLab(t)
	started, err := r.start(t, routedPlan(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []sandbox.Node{started.Machines()[0].Sandbox, {Name: ResolverName, Role: sandbox.RoleService}}
	for _, n := range started.Nodes() {
		nodes = append(nodes, n.Sandbox)
	}
	e := New(Config{Sandbox: r})
	attached, err := e.Attach(t.Context(), nodes, routedPlan(), started.Marker(), started.MachineMarker())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Attach(t.Context(), nodes, routedPlan(), started.Marker(), 0); err == nil || !strings.Contains(err.Error(), "no recorded marker for the machines") {
		t.Errorf("attached without the machines' marker: %v", err)
	}
	printer := attached.Machines()[0]
	for how, l := range map[string]*Lab{"started": started, "attached": attached} {
		serves := func(node int) bool {
			f, err := l.CompiledFilter(t.Context(), l.Nodes()[node])
			if err != nil {
				t.Fatal(err)
			}
			return l.Serves(f, printer)
		}
		if err := errors.Join(l.StillHolds(t.Context()), l.Forwards(t.Context(), printer)); err != nil || !serves(1) {
			t.Errorf("%s: office-router serves printer: %v, %v", how, serves(1), err)
		}
		// Another router's filter isn't the one to ask, whatever rules it has.
		if serves(0) || serves(2) {
			t.Errorf("%s: another node's filter shows that it serves printer", how)
		}
		for what, says := range signs {
			r.lacks[what] = true
			for ask, err := range map[string]error{"StillHolds": l.StillHolds(t.Context()), "Forwards": l.Forwards(t.Context(), printer)} {
				if err == nil || !strings.HasSuffix(err.Error(), says) {
					t.Errorf("%s: %s without its %s: %v", how, ask, what, err)
				}
			}
			if serves(1) != (what != "marker") {
				t.Errorf("%s: without its %s, Serves says %v", how, what, serves(1))
			}
			r.lacks[what] = false
		}
		whole := r.given["office-router"]
		r.given["office-router"] = nil
		for ask, err := range map[string]error{"StillHolds": l.StillHolds(t.Context()), "Forwards": l.Forwards(t.Context(), printer)} {
			if err == nil || !strings.Contains(err.Error(), "node office-router") {
				t.Errorf("%s: %s without the guard: %v", how, ask, err)
			}
		}
		r.given["office-router"] = whole
	}
}

// Nothing starts for a plan that can't be built.
func TestPlansWithRoutes(t *testing.T) {
	for says, change := range map[string]func(*engine.LabPlan){
		"a device can't be named tailsuite-resolver":              func(p *engine.LabPlan) { p.Devices[0].Name = ResolverName },
		"a machine can't be named tailsuite-resolver":             func(p *engine.LabPlan) { p.LANs[0].Machines[0].Name = ResolverName },
		"the router of the LAN office, nobody, isn't in the plan": func(p *engine.LabPlan) { p.LANs[0].Router = "nobody" },
		"the lab needs 2 addresses in 10.20.0.0/31": func(p *engine.LabPlan) {
			p.LANs[0].Range = netip.MustParsePrefix("10.20.0.0/31")
		},
	} {
		plan := routedPlan()
		plan.LANs = slices.Clone(plan.LANs)
		change(&plan)
		r := newRoutedLab(t)
		if _, err := r.start(t, plan, time.Second); err == nil || !strings.Contains(err.Error(), says) || len(r.networks)+len(r.nodeSpecs) != 0 {
			t.Errorf("%v, want %q, after starting %d networks", err, says, len(r.networks))
		}
	}
}
