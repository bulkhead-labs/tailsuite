//go:build integration

package headscale

import (
	"context"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Alice may reach what's behind both routers, and phone's bob nothing.
const lansPolicy = `{
	"tagOwners": {"tag:router": ["autogroup:admin"]},
	"grants": [{"src": ["alice@example.com"], "dst": ["10.0.0.0/8"], "ip": ["tcp:9100"]}],
}`

// lansPlan has a route inside another at office-router: printer is in both, and
// far in the wider one alone. on are those of office-router's that tofu/ lists.
func lansPlan(on ...string) engine.LabPlan {
	prefixes := func(ss ...string) (out []netip.Prefix) {
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	machine := func(name, ip string) model.Machine { return model.Machine{Name: name, IP: netip.MustParseAddr(ip)} }
	depot := prefixes("10.27.0.0/24")
	return engine.LabPlan{
		Devices: []engine.PlanDevice{
			{Name: "laptop", User: "alice@example.com"},
			{Name: "phone", User: "bob@example.com"},
			{Name: "office-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: prefixes(narrow, wide), Enabled: prefixes(on...)}},
			{Name: "depot-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: depot, Enabled: depot}},
		},
		LANs: []model.LAN{
			{Name: "office", Range: netip.MustParsePrefix(wide), Router: "office-router", Machines: []model.Machine{machine("printer", "10.26.0.15"), machine("far", "10.26.0.200")}},
			{Name: "depot", Range: depot[0], Router: "depot-router", Machines: []model.Machine{machine("scale", "10.27.0.9")}},
		},
	}
}

const narrow, wide = "10.26.0.0/25", "10.26.0.0/24"

// Machines behind subnet routers, on real headscale. The steps share one lab, and
// run in order: the last one breaks it for good.
func TestLANsOnHeadscale(t *testing.T) {
	ctx := context.Background()
	l := start(t, lansPolicy, lansPlan(narrow))
	low := lower(t, lansPolicy).Policy
	office, laptop := l.nodes["office-router"], l.nodes["laptop"]
	for _, m := range l.Machines() {
		l.nodes[m.Name] = engine.Node{Name: m.Name, Sandbox: m.Sandbox, IPv4: m.IPv4}
		l.listen(m.Name, 9100)
	}
	// reopened is the lab as a later command finds it, whose tofu/ lists these.
	reopened := func(on ...string) (*Lab, error) {
		nodes := []sandbox.Node{l.control}
		for _, n := range l.nodes {
			nodes = append(nodes, n.Sandbox)
		}
		return New(Config{Sandbox: l.sb}).Attach(ctx, nodes, lansPlan(on...))
	}
	routesOf := func(n engine.Node) (out []string) {
		t.Helper()
		nm, err := l.Netmap(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range nm.Peers {
			for _, r := range p.Routes {
				out = append(out, r.String())
			}
		}
		slices.Sort(out)
		return out
	}
	serves := func(lab *Lab) (out []string) {
		t.Helper()
		for _, m := range lab.Machines() {
			if lab.Serves(l.filter(m.Router), m) {
				out = append(out, m.Name)
			}
		}
		return out
	}
	reaches := func(from, to string) bool {
		t.Helper()
		r := l.probe(from, to, 9100)
		if r.Outcome == agent.Success && r.Peer != to {
			t.Errorf("%s → %s: %s answered", from, to, r.Peer)
		}
		return r.Outcome == agent.Success
	}
	inspect := func(node, format string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", format, sandbox.ResourceName(l.sb.RunID(), node)).CombinedOutput() //nolint:gosec // G204: this lab's own containers
		if err != nil {
			t.Fatalf("docker inspect %s: %v %s", node, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("a machine is reached only through its router", func(t *testing.T) {
		// Reached, and by nobody whom the policy doesn't let in.
		for to, want := range map[string]bool{"printer": true, "scale": true, "far": false} {
			if got := reaches("laptop", to); got != want {
				t.Errorf("laptop reaches %s: %v, want %v", to, got, want)
			}
		}
		if reaches("phone", "printer") {
			t.Error("phone reaches printer")
		}
		// None of them is on the tailnet.
		all, err := l.headscale(ctx, nil, "nodes", "list", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(all), `"given_name"`); got != 4 {
			t.Errorf("headscale has %d nodes, want the 4 devices", got)
		}
		for _, m := range l.Machines() {
			if got := inspect(m.Name, "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}"); got != sandbox.ResourceName(l.sb.RunID(), "lan-"+m.LAN) {
				t.Errorf("%s is on %q, want its LAN alone", m.Name, got)
			}
			// No privilege, and nothing of Tailscale's running.
			if got := inspect(m.Name, "{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{.HostConfig.CapDrop}} {{.HostConfig.Devices}} {{.HostConfig.Binds}}"); got != "false [] [ALL] [] []" {
				t.Errorf("%s's container has %s", m.Name, got)
			}
			if _, err := l.run(ctx, m.Sandbox, nil, "sh", "-c", "! pgrep tailscaled && ! ip link show "+engine.TailnetInterface+" 2>/dev/null"); err != nil {
				t.Errorf("%s runs Tailscale: %v", m.Name, err)
			}
			// Nor does it reach another LAN, or a device's address outside the tunnel.
			for _, to := range []string{"10.26.0.15", "10.27.0.9", laptop.IPv4.String(), laptop.Sandbox.Addrs["tailnet"].String()} {
				if to == m.IPv4.String() || m.LAN == "office" && strings.HasPrefix(to, "10.26.") {
					continue
				}
				if out, err := l.run(ctx, m.Sandbox, nil, "ip", "route", "get", to); err == nil {
					t.Errorf("%s has a way to %s: %s", m.Name, to, out)
				}
			}
		}
		// A router gets what every device gets, and forwarding in its own network
		// namespace.
		const container = "{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{.HostConfig.CapDrop}} {{.HostConfig.Devices}} {{.HostConfig.Binds}} {{.HostConfig.SecurityOpt}} {{.HostConfig.NetworkMode}}"
		if router, device := inspect("office-router", container), inspect("laptop", container); router != device || !strings.HasPrefix(device, "false [CAP_NET_ADMIN] [] ") {
			t.Errorf("office-router's container has\n%s\nand laptop's\n%s", router, device)
		}
		if got := inspect("laptop", `{{index .HostConfig.Sysctls "net.ipv4.ip_forward"}}`); got == "1" {
			t.Error("laptop forwards too")
		}
	})

	t.Run("a route inside another", func(t *testing.T) {
		// Only the narrower one is on. The policy's rule is there and has far in it,
		// and that's no sign that far is served.
		if got := serves(l.Lab); !slices.Equal(got, []string{"printer", "scale"}) {
			t.Errorf("served: %q", got)
		}
		if got := routesOf(laptop); !slices.Equal(got, []string{narrow, "10.27.0.0/24"}) {
			t.Errorf("laptop has the routes %q", got)
		}
		if got := routesOf(l.nodes["phone"]); len(got) != 0 {
			t.Errorf("phone has the routes %q", got)
		}
		if !l.filter("office-router").Admits(laptop.IPv4, 6, 9100, netip.MustParseAddr("10.26.0.200")) {
			t.Error("office-router's filter has no rule with far in it, so this shows nothing")
		}

		// With both on, far is served too, through the wider one.
		lab, err := reopened(narrow, wide)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, low); err != nil {
			t.Fatal(err)
		}
		if got := serves(lab); !slices.Equal(got, []string{"printer", "far", "scale"}) || !reaches("laptop", "far") || !reaches("laptop", "printer") {
			t.Errorf("served: %q", got)
		}
		if err := lab.StillHolds(ctx); err != nil {
			t.Error(err)
		}
	})

	t.Run("a route taken out of tofu is off", func(t *testing.T) {
		lab, err := reopened()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, low); err != nil {
			t.Fatal(err)
		}
		if got := serves(lab); !slices.Equal(got, []string{"scale"}) || reaches("laptop", "printer") || !reaches("laptop", "scale") {
			t.Errorf("served: %q", got)
		}
		if got := routesOf(laptop); !slices.Equal(got, []string{"10.27.0.0/24"}) {
			t.Errorf("laptop has the routes %q", got)
		}
	})

	t.Run("a route that another process turns off", func(t *testing.T) {
		lab, err := reopened(narrow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, low); err != nil {
			t.Fatal(err)
		}
		if err := lab.StillHolds(ctx); err != nil {
			t.Fatal(err)
		}
		now, err := lab.routesOf(ctx, "office-router")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", now.ID.String(), "--routes", ""); err != nil {
			t.Fatal(err)
		}
		eventually(t, "office-router stops serving printer", func() bool { return !slices.Contains(serves(lab), "printer") })
		if err := lab.StillHolds(ctx); err == nil || !strings.Contains(err.Error(), "node office-router no longer serves printer") {
			t.Errorf("StillHolds: %v", err)
		}
	})

	t.Run("a router that doesn't forward", func(t *testing.T) {
		lab, err := reopened(narrow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, low); err != nil {
			t.Fatal(err)
		}
		printer := lab.Machines()[0]
		if err := lab.Forwards(ctx, printer); err != nil {
			t.Fatal(err)
		}
		if _, err := l.run(ctx, office.Sandbox, nil, "ip", "rule", "del", "pref", "100", "iif", engine.TailnetInterface); err != nil {
			t.Fatal(err)
		}
		for what, err := range map[string]error{"Forwards": lab.Forwards(ctx, printer), "StillHolds": lab.StillHolds(ctx)} {
			if err == nil || !strings.Contains(err.Error(), "node office-router") {
				t.Errorf("%s: %v", what, err)
			}
		}
		if _, err := reopened(narrow); err == nil || !strings.Contains(err.Error(), "node office-router") {
			t.Errorf("Attach: %v", err)
		}
		if _, err := l.run(ctx, office.Sandbox, nil, "ip", "rule", "add", "pref", "100", "iif", engine.TailnetInterface, "lookup", "171"); err != nil {
			t.Fatal(err)
		}
		if _, err := reopened(narrow); err != nil {
			t.Errorf("with its rule back: %v", err)
		}
	})

	// Its key was used and its rules are gone, so it's neither on the tailnet nor
	// guarded.
	t.Run("a restarted router is not trusted", func(t *testing.T) {
		if out, err := exec.CommandContext(ctx, "docker", "restart", "-t", "1", sandbox.ResourceName(l.sb.RunID(), "office-router")).CombinedOutput(); err != nil { //nolint:gosec // G204: this lab's own container
			t.Fatalf("%v %s", err, out)
		}
		if _, err := reopened(narrow); err == nil {
			t.Error("the lab is taken as it was")
		} else {
			t.Log(err)
		}
		if reaches("laptop", "printer") {
			t.Error("laptop still reaches printer")
		}
		if err := l.Forwards(ctx, l.Machines()[0]); err == nil {
			t.Error("its guard is there")
		}
	})
}
