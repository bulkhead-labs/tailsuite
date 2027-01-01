//go:build integration

package headscale

import (
	"context"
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

// Alice and the subnet router may use the internet. Carol's rule has all the addresses
// that the stand-in may have, and isn't one for the internet. The rules for one's own
// devices are in the exit node's filter too, and so are those for tag:prod. headscale
// would reject the approver, and the rule to 0.0.0.0/0.
const exitNodePolicy = `{
	"tagOwners": {"tag:prod": ["autogroup:admin"], "tag:router": ["autogroup:admin"], "tag:exit": ["autogroup:admin"]},
	"autoApprovers": {"exitNode": ["autogroup:member"]},
	"grants": [
		{"src": ["alice@example.com", "tag:router"], "dst": ["autogroup:internet"], "ip": ["*"]},
		{"src": ["alice@example.com"], "dst": ["10.0.0.0/8", "tag:prod"], "ip": ["*"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
		{"src": ["carol@example.com"], "dst": ["198.51.100.0/24", "203.0.113.0/24"], "ip": ["*"]},
		{"src": ["bob@example.com"], "dst": ["0.0.0.0/0"], "ip": ["*"]},
	],
}`

// publicIPv4 is every public IPv4 address, as a rule for "public only" lists them.
const publicIPv4 = "0.0.0.0/5 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3 64.0.0.0/3 96.0.0.0/6 100.0.0.0/10 100.128.0.0/9 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5 112.0.0.0/4 128.0.0.0/3 160.0.0.0/5 168.0.0.0/8 169.0.0.0/9 169.128.0.0/10 169.192.0.0/11 169.224.0.0/12 169.240.0.0/13 169.248.0.0/14 169.252.0.0/15 169.255.0.0/16 170.0.0.0/7 172.0.0.0/12 172.32.0.0/11 172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4 224.0.0.0/3"

// An exit node on real headscale, which is the router of a LAN too, beside a subnet
// router that uses it. The steps share one lab, and run in order.
func TestExitNodeOnHeadscale(t *testing.T) {
	ctx := context.Background()
	cli, err := docker.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	taken, err := docker.Ranges(ctx, cli)
	_ = cli.Close()
	if err != nil {
		t.Fatal(err)
	}
	const office, annex, internet = "10.26.0.0/24", "10.30.0.0/24", "0.0.0.0/0"
	var standIn *engine.LAN
	plan := func(on ...string) engine.LabPlan {
		prefix := netip.MustParsePrefix
		exit := model.Routes{Advertised: []netip.Prefix{prefix(annex)}}
		for _, r := range on {
			exit.Enabled = append(exit.Enabled, prefix(r))
		}
		return engine.LabPlan{
			Devices: []engine.PlanDevice{
				{Name: "laptop", User: "alice@example.com"}, {Name: "phone", User: "bob@example.com"}, {Name: "desk", User: "carol@example.com"},
				{Name: "server", Tags: []string{"tag:prod"}},
				{Name: "office-router", Tags: []string{"tag:router"}, Routes: model.Routes{Advertised: []netip.Prefix{prefix(office)}, Enabled: []netip.Prefix{prefix(office)}}},
				{Name: "exit-1", Tags: []string{"tag:exit"}, Routes: exit},
			},
			LANs: []model.LAN{
				{Name: "office", Range: prefix(office), Router: "office-router", Machines: []model.Machine{{Name: "printer", IP: netip.MustParseAddr("10.26.0.15")}}},
				{Name: "annex", Range: prefix(annex), Router: "exit-1", Machines: []model.Machine{{Name: "camera", IP: netip.MustParseAddr("10.30.0.15")}}},
			},
			Internet: standIn,
		}
	}
	in, err := engine.PlanStandIn("exit-1", plan(), taken)
	if err != nil {
		t.Fatal(err)
	}
	standIn = &in

	l := start(t, exitNodePolicy, plan(annex, internet))
	low := lower(t, exitNodePolicy).Policy
	exit := l.nodes["exit-1"]
	web, ok := l.Internet()
	if !ok || web.IPv4 != in.Machines[0].IP {
		t.Fatalf("the stand-in: %+v, %v", web, ok)
	}
	devices := l.Nodes()
	users := slices.DeleteFunc(slices.Clone(devices), func(n engine.Node) bool { return n.Name == exit.Name })
	for _, m := range append(l.Machines(), web) {
		l.nodes[m.Name] = engine.Node{Name: m.Name, Sandbox: m.Sandbox, IPv4: m.IPv4}
	}
	for _, n := range []string{"server", "printer", "camera", model.Internet} {
		l.listenOn(n, agent.Listener{Proto: "tcp", Port: 443}, agent.Listener{Proto: "udp", Port: 443})
	}
	sessions := map[string]func(to, proto string) (agent.ProbeResult, error){}
	for _, n := range users {
		s := l.session(n.Name)
		sessions[n.Name] = func(to, proto string) (agent.ProbeResult, error) {
			spec := agent.ProbeSpec{Proto: proto, Host: l.nodes[to].IPv4.String(), Port: 443, Via: engine.TailnetInterface, Timeout: agent.Duration(1500 * time.Millisecond)}
			if proto == "icmp" {
				spec.Port = 0
			}
			return s.Probe(ctx, spec)
		}
	}
	// opens probes every path in want, the devices at once, over all three protocols
	// where it's to the internet. "+" is one that has to be open. Each step has open
	// ones, so its closed ones aren't a lab where nothing works.
	opens := func(when string, want map[string]string) {
		t.Helper()
		var all sync.WaitGroup
		for from, tos := range want {
			all.Go(func() {
				for _, to := range strings.Fields(tos) {
					to, open := strings.CutPrefix(to, "+")
					protocols := []string{"tcp"}
					if to == model.Internet {
						protocols = append(protocols, "udp", "icmp")
					}
					for _, proto := range protocols {
						r, err := sessions[from](to, proto)
						if err != nil || (r.Outcome == agent.Success) != open || open && proto != "icmp" && r.Peer != to {
							t.Errorf("%s: %s → %s over %s: %+v, %v; want it open: %v", when, from, to, proto, r, err, open)
						}
					}
				}
			})
		}
		all.Wait()
	}
	// reopened is the lab as a later command finds it, with this plan.
	reopened := func(p engine.LabPlan, without ...string) (*Lab, error) {
		nodes := []sandbox.Node{l.control}
		for _, n := range l.nodes {
			if !slices.Contains(without, n.Name) {
				nodes = append(nodes, n.Sandbox)
			}
		}
		return New(Config{Sandbox: l.sb}).Attach(ctx, nodes, p)
	}
	// again is a later command that applies the policy.
	again := func(pol []byte, on ...string) *Lab {
		t.Helper()
		lab, err := reopened(plan(on...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, pol); err != nil {
			t.Fatal(err)
		}
		return lab
	}
	// approve is what another process does to exit-1's routes.
	approve := func(routes string) {
		t.Helper()
		now, err := l.routesOf(ctx, exit.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.headscale(ctx, nil, "nodes", "approve-routes", "--identifier", now.ID.String(), "--routes", routes); err != nil {
			t.Fatal(err)
		}
	}
	using := func() (out []string) {
		t.Helper()
		for _, n := range devices {
			id, err := l.exitOf(ctx, n)
			if err != nil {
				t.Fatal(err)
			}
			if id != "" {
				out = append(out, n.Name)
			}
		}
		return out
	}
	everyone := []string{"laptop", "phone", "desk", "server", "office-router"}
	camera := l.Machines()[1]
	asPlanned := map[string]string{
		"laptop":        "+internet +camera +printer +server",
		"office-router": "+internet camera server",
		"phone":         "internet camera printer server",
		"desk":          "internet camera",
		"server":        "internet",
	}

	t.Run("the policy decides", func(t *testing.T) {
		if got := using(); !slices.Equal(got, everyone) {
			t.Errorf("%q use the exit node, want %q", got, everyone)
		}
		for _, n := range users {
			if err := l.UsesExit(ctx, n); err != nil {
				t.Error(err)
			}
		}
		opens("as it started", asPlanned)
		if err := l.StillHolds(ctx); err != nil {
			t.Error(err)
		}
		// The filter has rules for everyone's devices, and laptop is the only person's
		// device that it lets in to the internet.
		f := l.filter(exit.Name)
		if !f.Admits(l.nodes["laptop"].IPv4, 6, 443, l.nodes["server"].IPv4) || !f.Admits(l.nodes["phone"].IPv4, 6, 443, l.nodes["phone"].IPv4) {
			t.Error("exit-1's filter has its own rules alone, so this shows nothing about the others'")
		}
		if nm, err := l.Netmap(ctx, l.nodes["phone"]); err != nil || len(nm.Peers) != 0 {
			t.Errorf("phone has peers: %+v, %v", nm.Peers, err)
		}
	})

	// The copy of the policy that headscale gets lacks the two parts that it rejects.
	t.Run("what headscale rejects", func(t *testing.T) {
		for policy, takes := range map[string]bool{
			`{"grants": [{"src": ["*"], "dst": ["0.0.0.0/0"], "ip": ["*"]}]}`:          false,
			`{"grants": [{"src": ["*"], "dst": ["::/0"], "ip": ["*"]}]}`:               false,
			`{"grants": [{"src": ["*"], "dst": ["autogroup:internet"], "ip": ["*"]}]}`: true,
			`{"acls": [{"action": "accept", "src": ["*"], "dst": ["0.0.0.0/0:*"]}]}`:   true,
			`{"autoApprovers": {"exitNode": ["autogroup:member"]}, "grants": []}`:      false,
			`{"autoApprovers": {"exitNode": ["alice@example.com"]}, "grants": []}`:     true,
		} {
			if _, err := l.headscale(ctx, []byte(policy), "policy", "check", "-f", "/dev/stdin"); (err == nil) != takes {
				t.Errorf("headscale takes %s: %v, want %v", policy, err, takes)
			}
		}
	})

	t.Run("the LAN's route is turned off", func(t *testing.T) {
		lab := again(low, annex, internet)
		if err := lab.Forwards(ctx, camera); err != nil {
			t.Fatal(err)
		}
		approve("0.0.0.0/0,::/0")
		eventually(t, "camera's sign goes", func() bool { return lab.Forwards(ctx, camera) != nil })
		// Its marker stays in the filter, so that alone would say that it's served.
		if !lab.Serves(l.filter(exit.Name), camera) {
			t.Error("camera's marker went too, so this shows nothing about the other sign")
		}
		if err := lab.StillHolds(ctx); err == nil || !strings.Contains(err.Error(), "node exit-1 no longer serves camera") {
			t.Errorf("StillHolds: %v", err)
		}
		if err := lab.Forwards(ctx, web); err != nil {
			t.Errorf("the way to the internet: %v", err)
		}
		approve("0.0.0.0/0,::/0," + annex)
		eventually(t, "camera's sign is back", func() bool { return lab.Forwards(ctx, camera) == nil })
		if err := lab.StillHolds(ctx); err != nil {
			t.Error(err)
		}
	})

	t.Run("the exit node's route is turned off", func(t *testing.T) {
		lab := again(low, annex, internet)
		signs := func() (own, marker bool) {
			return lab.ExitRouteOn(ctx) == nil, lab.Serves(l.filter(exit.Name), web)
		}
		if own, marker := signs(); !own || !marker {
			t.Fatalf("its own map: %v, and the marker: %v", own, marker)
		}
		approve(annex)
		eventually(t, "both signs go", func() bool { own, marker := signs(); return !own && !marker })
		if err := lab.StillHolds(ctx); err == nil || !strings.Contains(err.Error(), "node exit-1 no longer serves internet") {
			t.Errorf("StillHolds: %v", err)
		}
		if err := lab.Forwards(ctx, web); err == nil {
			t.Error("exit-1 still forwards to the internet")
		}
		opens("with the exit node off", map[string]string{"laptop": "internet +camera +printer"})
		approve("0.0.0.0/0,::/0," + annex)
		eventually(t, "both signs are back", func() bool { own, marker := signs(); return own && marker })
		eventually(t, "the lab holds again", func() bool { return lab.StillHolds(ctx) == nil })
	})

	// phone was told of the exit node while the policy hid it, and sends to a cloud's
	// metadata address all the time, as a cloud's machine does. exit-1 is held up, so it
	// learns of phone after phone learns of it.
	t.Run("a later policy", func(t *testing.T) {
		if _, err := l.run(ctx, l.nodes["phone"].Sandbox, nil, "sh", "-c", "(while :; do ping -c 1 -W 1 169.254.169.254; sleep 0.02; done) >/dev/null 2>&1 &"); err != nil {
			t.Fatal(err)
		}
		if _, err := l.run(ctx, exit.Sandbox, nil, "sh", "-c", "(sleep 1; killall -STOP tailscaled; sleep 1.5; killall -CONT tailscaled) >/dev/null 2>&1 &"); err != nil {
			t.Fatal(err)
		}
		again(lower(t, `{
			"tagOwners": {"tag:prod": [], "tag:router": [], "tag:exit": []},
			"grants": [{"src": ["bob@example.com"], "dst": ["*"], "ip": ["*"]}, {"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["*"]}],
		}`).Policy, annex, internet)
		opens("with a policy for bob", map[string]string{"laptop": "internet camera +server", "phone": "+internet +camera +printer +server", "office-router": "internet"})
		again(low, annex, internet)
		opens("with the first one again", map[string]string{"laptop": "+internet", "phone": "internet"})
	})

	// headscale gives nobody an exit node for a rule that has only a part of its internet,
	// and the wait mustn't ask for one. Where it does give one, the lab waits for it.
	// laptop has the way in each, so the lab is one that works.
	t.Run("most of the internet", func(t *testing.T) {
		public := strings.Split(publicIPv4, " ")
		for name, c := range map[string]struct {
			dst  []string
			peer bool
		}{
			"every public IPv4 address":               {public, false},
			"those, less 8.0.0.0/7":                   {slices.DeleteFunc(slices.Clone(public), func(p string) bool { return p == "8.0.0.0/7" }), false},
			"every public IPv4 address, and 2000::/3": {append(slices.Clone(public), "2000::/3"), true},
			"every public IPv4 address, and 2000::/4": {append(slices.Clone(public), "2000::/4"), false},
			"all of IPv4 in two halves":               {[]string{"0.0.0.0/1", "128.0.0.0/1"}, true},
			"one half":                                {[]string{"128.0.0.0/1"}, false},
		} {
			lab := again(lower(t, `{
				"tagOwners": {"tag:prod": [], "tag:router": [], "tag:exit": []},
				"grants": [{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["*"]}, {"src": ["carol@example.com"], "dst": ["`+strings.Join(c.dst, `", "`)+`"], "ip": ["*"]}],
			}`).Policy, annex, internet)
			nm, err := lab.Netmap(ctx, l.nodes["desk"])
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(nm.Peers, func(p engine.Peer) bool { return slices.Contains(p.Addrs, exit.IPv4) }); got != c.peer {
				t.Errorf("%s: desk has exit-1 as a peer: %v, want %v", name, got, c.peer)
			}
			opens(name, map[string]string{"laptop": "+internet"})
		}
	})

	t.Run("taken out of tofu", func(t *testing.T) {
		lab := again(low, annex)
		if got := using(); len(got) != 0 {
			t.Errorf("%q still use the exit node", got)
		}
		if lab.ExitRouteOn(ctx) == nil {
			t.Error("the exit node's route is on")
		}
		if err := lab.StillHolds(ctx); err != nil {
			t.Error(err)
		}
		opens("without an exit node", map[string]string{"laptop": "internet +camera +printer", "phone": "camera"})
	})

	t.Run("another lab than the plan's", func(t *testing.T) {
		p := plan(annex, internet)
		other := in
		for _, r := range engine.StandInRanges() {
			if at, err := engine.StandInAt("exit-1", netip.PrefixFrom(r.Addr(), in.Range.Bits())); err == nil && at.Range != in.Range {
				other = at
			}
		}
		p.Internet = &other
		if _, err := reopened(p); err == nil || !strings.Contains(err.Error(), "and the plan has it at "+other.Machines[0].IP.String()) {
			t.Errorf("on another block: %v", err)
		}
		if _, err := reopened(plan(annex, internet), model.Internet); err == nil || !strings.Contains(err.Error(), "has no stand-in for the internet") {
			t.Errorf("without its stand-in: %v", err)
		}
	})

	t.Run("a broken guard", func(t *testing.T) {
		lab, err := reopened(plan(annex, internet))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.run(ctx, exit.Sandbox, nil, "ip", "rule", "del", "pref", "100", "iif", engine.TailnetInterface); err != nil {
			t.Fatal(err)
		}
		if _, err := lab.Apply(ctx, low); err == nil || !strings.Contains(err.Error(), "node exit-1: the guard around the lab isn't whole") {
			t.Errorf("Apply: %v", err)
		}
		if got := using(); len(got) != 0 {
			t.Errorf("%q were told to use it", got)
		}
		if _, err := l.run(ctx, exit.Sandbox, nil, "ip", "rule", "add", "pref", "100", "iif", engine.TailnetInterface, "lookup", "171"); err != nil {
			t.Fatal(err)
		}
		again(low, annex, internet)
		opens("with the guard back", asPlanned)
	})
}
