//go:build integration

package runner

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Two LANs, each behind its router. The first grant has the shape of Tailscale's
// own example for subnet routers: a group and two ranges, to two IPv4 ranges and
// an IPv6 one. depot-router's route is wider than its LAN.
var lansProject = map[string]string{
	project.LabFile: `# Synthetic.
version: 1
users:
  alice@example.com: { roles: [admin] }
  bob@example.com: { roles: [member] }
devices:
  laptop: { user: alice@example.com }
  phone: { user: alice@example.com }
  guest: { user: bob@example.com }
  server: { os: linux, listen: [{ tcp: 443 }] }
  office-router: { os: linux, routes: [10.28.0.0/24] }
  depot-router: { os: linux, routes: [10.29.0.0/16] }
lans:
  office:
    range: 10.28.0.0/24
    router: office-router
    hosts:
      printer: { ip: 10.28.0.15, listen: [{ tcp: 9100 }, { udp: 9100 }, { tcp: 22 }] }
      nas: { ip: 10.28.0.40, listen: [{ tcp: 445 }] }
  depot:
    range: 10.29.4.0/24
    router: depot-router
    hosts:
      scale: { ip: 10.29.4.9, listen: [{ udp: 5000 }] }
`,
	project.PolicyFile: `// Synthetic.
{
	"groups": {"group:office": ["alice@example.com"]},
	"tagOwners": {"tag:router": ["autogroup:admin"], "tag:prod": ["autogroup:admin"]},
	"autoApprovers": {"routes": {"10.0.0.0/8": ["tag:router"]}},
	"grants": [
		{"src": ["group:office", "192.0.2.0/24", "198.51.100.0/24"], "dst": ["10.28.0.0/24", "10.29.4.0/24", "2001:db8:5::/48"], "ip": ["9100", "udp:5000"]},
		{"src": ["bob@example.com"], "dst": ["10.28.0.40"], "ip": ["tcp:445"]},
		{"src": ["group:office"], "dst": ["tag:prod"], "ip": ["tcp:443"]},
	],
	"tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["10.28.0.15:9100"], "deny": ["10.28.0.15:22"]}],
}`,
	project.TFVarsFile: `devices = {
  server        = { tags = ["tag:prod"] }
  office-router = { tags = ["tag:router"], routes = ["10.28.0.0/24"] }
  depot-router  = { tags = ["tag:router"], routes = ["10.29.0.0/16"] }
}
`,
}

// lanTest is a test of one path to a machine.
func lanTest(from, to, proto string, port int, expect string) suite.Test {
	name := from + " " + expect + " " + to + " " + proto
	if proto == "icmp" {
		return ping(name, from, to, expect)
	}
	if port != 9100 {
		name += " on another port"
	}
	return suite.Test{Name: name, From: from, To: to, Port: port, Probe: proto, Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{proto}}
}

func TestLANs(t *testing.T) { lansWith(t, lansProject) }

// The same with an exit node in the lab, which every device uses, office-router too.
// Each path has the same result. But every device has a route to everywhere then, so
// what the policy doesn't let through is dropped on its way and never lacks a route.
func TestLANsWithAnExitNode(t *testing.T) {
	files := maps.Clone(lansProject)
	for file, add := range map[string][2]string{
		project.LabFile:    {"devices:\n", "  exit-1: { os: linux, exit_node: true }\n"},
		project.TFVarsFile: {"devices = {\n", `  exit-1        = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }` + "\n"},
		project.PolicyFile: {"\"grants\": [\n", `		{"src": ["group:office", "tag:router"], "dst": ["autogroup:internet"], "ip": ["*"]},` + "\n"},
	} {
		files[file] = strings.Replace(files[file], add[0], add[0]+add[1], 1)
	}
	files[project.PolicyFile] = strings.Replace(files[project.PolicyFile], `"tagOwners": {`, `"tagOwners": {"tag:exit": ["autogroup:admin"], `, 1)
	lansWith(t, files)
}

// The steps share one lab, and run in order: each puts back what it broke, but for
// the last.
func lansWith(t *testing.T, files map[string]string) {
	dir := t.TempDir()
	for file, text := range files {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := startProject(t, dir,
		lanTest("laptop", "printer", "tcp", 9100, suite.Allow),
		lanTest("laptop", "printer", "udp", 9100, suite.Allow),
		lanTest("laptop", "printer", "icmp", 0, suite.Allow),
		lanTest("guest", "printer", "tcp", 9100, suite.Deny),
		lanTest("guest", "printer", "udp", 9100, suite.Deny),
		lanTest("guest", "printer", "icmp", 0, suite.Deny),
		lanTest("server", "printer", "tcp", 9100, suite.Deny),
		lanTest("server", "printer", "udp", 9100, suite.Deny),
		lanTest("server", "printer", "icmp", 0, suite.Deny),
		lanTest("laptop", "printer", "tcp", 22, suite.Deny),
		lanTest("laptop", "nas", "tcp", 445, suite.Deny),
		lanTest("guest", "nas", "tcp", 445, suite.Allow),
		lanTest("laptop", "scale", "udp", 5000, suite.Allow),
		lanTest("guest", "scale", "udp", 5000, suite.Deny),
		lanTest("guest", "printer", "tcp", 9100, suite.Allow), // wrong
		lanTest("laptop", "printer", "tcp", 9100, suite.Deny)) // wrong
	t.Run("TestTheLANSuite", f.theLANSuite)
	t.Run("TestChangedListenersOfAMachineAreUnknown", f.changedListenersOfAMachine)
	t.Run("TestARouteThatIsOffIsNeverADeny", f.aRouteThatIsOff)
	t.Run("TestNoForwardingIsNeverADeny", f.noForwarding)
	t.Run("TestAStoppedMachineIsNeverADeny", f.aStoppedMachine)
	t.Run("TestAStoppedRouterIsNeverADeny", f.aStoppedRouter)
}

func (f *fixture) theLANSuite(t *testing.T) {
	cfg := f.config()
	cfg.Matrix = f.matrix()
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	run := f.run(t, cfg, f.planned())
	const onLAN = "office-router on the LAN"
	noRoute := noRoute
	if in, ok := f.lab.(*headscale.Lab).Internet(); ok {
		noRoute = dropped
		for _, n := range f.lab.Nodes() {
			if err := f.lab.(*headscale.Lab).UsesExit(context.Background(), n); (err == nil) != (n.Name != in.Router) {
				t.Errorf("%s uses the exit node: %v", n.Name, err)
			}
		}
	}
	for name, want := range map[string]struct {
		result              Result
		saw, ended, control string // the control is a device, or the router from its own side
	}{
		"laptop allow printer tcp":                             {Pass, sawReached, answered, ""},
		"laptop allow printer udp":                             {Pass, sawReached, answered, ""},
		"laptop allow printer icmp":                            {Pass, sawReached, answered, ""},
		"guest deny printer tcp":                               {Pass, sawBlocked, dropped, "laptop"}, // it has the route, for nas
		"guest deny printer udp":                               {Pass, sawBlocked, dropped, "laptop"},
		"guest deny printer icmp":                              {Pass, sawBlocked, dropped, "laptop"},
		"server deny printer tcp":                              {Pass, sawBlocked, noRoute, "laptop"},
		"server deny printer udp":                              {Pass, sawBlocked, noRoute, "laptop"},
		"server deny printer icmp":                             {Pass, sawBlocked, noRoute, "laptop"},
		"laptop deny printer tcp on another port":              {Pass, sawBlocked, dropped, onLAN}, // nobody may
		"laptop deny nas tcp on another port":                  {Pass, sawBlocked, dropped, "guest"},
		"guest allow nas tcp on another port":                  {Pass, sawReached, answered, ""},
		"laptop allow scale udp on another port":               {Pass, sawReached, answered, ""},
		"guest deny scale udp on another port":                 {Pass, sawBlocked, noRoute, "laptop"},
		"guest allow printer tcp":                              {Fail, sawBlocked, dropped, "laptop"},
		"laptop deny printer tcp":                              {Fail, sawReached, answered, ""},
		"policy tests[0]: alice@example.com → 10.28.0.15:9100": {Pass, sawReached, answered, ""},
		"policy tests[0]: alice@example.com → 10.28.0.15:22":   {Pass, sawBlocked, dropped, onLAN},
	} {
		tr := test(t, run, name)
		p := tr.Pairs[0]
		h := p.Halves[0]
		if tr.Result != want.result || h.Saw != want.saw || ended(h.Outcome) != want.ended {
			t.Errorf("%s: %s, %s, %s (%s), want %+v", name, tr.Result, h.Saw, ended(h.Outcome), tr.Reason, want)
		}
		if want.ended == answered && h.Protocol != "icmp" && h.Outcome.Peer != p.To {
			t.Errorf("%s: %q answered", name, h.Outcome.Peer)
		}
		if want.ended == noRoute && noRoute != dropped && !strings.Contains(h.Reason, "holds no route to the LAN "+p.Through.LAN) {
			t.Errorf("%s says %q", name, h.Reason)
		}
		got := ""
		if c := h.Control; c != nil {
			if got = c.From; c.OnLAN {
				got += " on the LAN"
			}
			if !c.Alive || h.Protocol != "icmp" && c.Outcome.Peer != p.To {
				t.Errorf("%s: the control saw %+v", name, c)
			}
		}
		if got != want.control {
			t.Errorf("%s: the control is %q, want %q", name, got, want.control)
		}
	}
	// The matrix has the devices alone, and each of its cells is still decided.
	for _, c := range run.Matrix.Cells {
		if want := c.From == "laptop" || c.From == "phone"; (c.State == CellOpen) != (want && c.To == "server") || c.State != CellOpen && c.State != CellClosed {
			t.Errorf("%s > %s:%d is %s (%s)", c.From, c.To, c.Port, c.State, c.Reason)
		}
	}
	if want := (Summary{Pass: 16, Fail: 2}); run.Summary != want || run.Exit != 1 {
		t.Errorf("exit %d, summary %+v, want %+v", run.Exit, run.Summary, want)
	}
}

// broken runs a deny of each kind and an allow while something about office is
// broken, and wants each to be UNKNOWN for this cause and in these words. A path
// to the other LAN is as it was.
func (f *fixture) broken(t *testing.T, cause, words string, breakIt func()) {
	t.Helper()
	cfg := f.config()
	cfg.afterDeclare = breakIt
	office := []string{"guest deny printer tcp", "server deny printer udp", "guest deny printer icmp", "laptop deny printer tcp on another port", "laptop allow printer tcp"}
	run := f.run(t, cfg, f.only(append([]string{"guest deny scale udp on another port", "laptop allow scale udp on another port"}, office...)...))
	for _, name := range office {
		tr := test(t, run, name)
		p := tr.Pairs[0]
		if got := became(t, run, name); tr.Result != Unknown || p.Cause != cause && p.Halves[0].Cause != cause || !strings.Contains(tr.Reason, words) {
			t.Errorf("%s: %s (%s), want %s, %q", name, got, tr.Reason, cause, words)
		}
	}
	for _, tr := range run.Tests {
		if tr.Pairs[0].To == "scale" && tr.Result != Pass {
			t.Errorf("%s: %s (%s)", tr.Name, tr.Result, tr.Reason)
		}
	}
}

// whole is the control: every path to office is proven again.
func (f *fixture) whole(t *testing.T) {
	t.Helper()
	low, err := headscale.Lower(f.project.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.lab.(*headscale.Lab).Apply(context.Background(), low.Policy); err != nil {
		t.Fatal(err)
	}
	for _, tr := range f.run(t, f.config(), f.only("guest deny printer tcp", "laptop deny printer tcp on another port", "laptop allow printer tcp")).Tests {
		if tr.Result != Pass {
			t.Errorf("once it's whole again, %s: %s (%s)", tr.Name, tr.Result, tr.Reason)
		}
	}
}

func (f *fixture) printer(t *testing.T) engine.LANNode {
	t.Helper()
	all := f.lab.Machines()
	i := slices.IndexFunc(all, func(m engine.LANNode) bool { return m.Name == "printer" })
	if i < 0 {
		t.Fatalf("no printer in %+v", all)
	}
	return all[i]
}

func (f *fixture) changedListenersOfAMachine(t *testing.T) {
	f.broken(t, "moved", "printer's listeners changed", func() {
		s, err := control.Start(context.Background(), f.sb, f.printer(t).Sandbox)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = s.Close() }()
		if _, _, err := s.SetListeners(context.Background(), []agent.Listener{}); err != nil {
			t.Error(err)
		}
	})
	f.whole(t)
}

// office-router is up, and its filter is this run's. headscale has turned its route
// off, so it has nothing for anyone in it, as if the policy said so.
func (f *fixture) aRouteThatIsOff(t *testing.T) {
	f.broken(t, "route-down", "office-router isn't serving 10.28.0.0/24 in the lab", func() {
		headscale := func(args ...string) string {
			nodes := f.sb.Nodes()
			i := slices.IndexFunc(nodes, func(n sandbox.Node) bool { return n.Role == sandbox.RoleService })
			var out, words strings.Builder
			code, err := f.sb.Exec(context.Background(), nodes[i], sandbox.ExecSpec{Cmd: append([]string{"headscale"}, args...), Stdout: &out, Stderr: &words})
			if err != nil || code != 0 {
				t.Errorf("headscale %q: %d %v %s", args, code, err, words.String())
			}
			return out.String()
		}
		var listed []struct {
			ID   json.Number `json:"id"`
			Name string      `json:"given_name"`
		}
		if err := json.Unmarshal([]byte(headscale("nodes", "list", "-o", "json")), &listed); err != nil {
			t.Error(err)
		}
		for _, n := range listed {
			if n.Name == "office-router" {
				headscale("nodes", "approve-routes", "--identifier", n.ID.String(), "--routes", "")
			}
		}
		// Until the router hears of it, the path is as open as it was.
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			got, err := f.lab.CompiledFilter(context.Background(), node(t, f, "office-router"))
			if err == nil && !f.lab.Serves(got, f.printer(t)) {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("office-router still serves printer (%v)", err)
				return
			}
		}
	})
	f.whole(t)
}

// The router serves the route, and its kernel doesn't pass anything on.
func (f *fixture) noForwarding(t *testing.T) {
	const rule = "pref 99 iif " + engine.TailnetInterface + " blackhole"
	f.broken(t, "route-down", "the check that office-router forwards to its LANs and nowhere else failed", func() { f.sh(t, "office-router", "ip rule add "+rule) })
	f.sh(t, "office-router", "ip rule del "+rule)
	f.whole(t)
}

// docker runs a docker command on one of the lab's containers.
func (f *fixture) docker(t *testing.T, command, node string) {
	t.Helper()
	if out, err := exec.CommandContext(context.Background(), "docker", command, sandbox.ResourceName(f.sb.RunID(), node)).CombinedOutput(); err != nil { //nolint:gosec // G204: this lab's own container
		t.Errorf("docker %s %s: %v %s", command, node, err, out)
	}
}

// reattached is the lab as a later command finds it.
func (f *fixture) reattached() error {
	sb, err := docker.Attach(context.Background(), f.sb.RunID())
	if err != nil {
		return err
	}
	defer func() { _ = sb.Close() }()
	_, err = headscale.New(headscale.Config{Sandbox: sb}).Attach(context.Background(), sb.Nodes(), f.plan)
	return err
}

func (f *fixture) aStoppedMachine(t *testing.T) {
	f.broken(t, "moved", "printer's agent", func() { f.docker(t, "kill", "printer") })
	if err := f.reattached(); err == nil || !strings.Contains(err.Error(), "printer is exited, not running") {
		t.Errorf("a later command: %v", err)
	}
	// It comes back with its address, and the next run declares its listeners.
	f.docker(t, "start", "printer")
	if err := f.reattached(); err != nil {
		t.Error(err)
	}
	f.whole(t)
}

func (f *fixture) aStoppedRouter(t *testing.T) {
	f.broken(t, "filter-unreadable", "office-router's packet filter couldn't be read: the router may be down", func() { f.docker(t, "kill", "office-router") })
}
