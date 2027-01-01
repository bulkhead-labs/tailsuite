//go:build integration || tailscale

package tailscale

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// Machines behind subnet routers under the Tailscale engine's own copy of a policy.
// The same steps run twice, as those for logins do (sshlab_test.go): on headscale
// (TestTailscaleCopyRoutesOnHeadscale), and on a real tailnet, in a run that the
// maintainer approves (TestSubnetRoutes).

// routesFiles are the project. tofu/ lists the routes of office-router and
// spare-router, and spare-router's leads to no LAN. depot-router's isn't listed, though
// the policy has a rule for scale behind it. guest's is named by an approver alone.
var routesFiles = map[string]string{
	project.LabFile: `# Synthetic.
version: 1
users:
  alice@example.com: { roles: [admin] }
  bob@example.com: { roles: [member] }
devices:
  laptop: { user: alice@example.com }
  guest: { user: bob@example.com, routes: [10.39.0.0/24] }
  office-router: { os: linux, routes: [10.36.0.0/24] }
  depot-router: { os: linux, routes: [10.37.0.0/24] }
  spare-router: { os: linux, routes: [10.38.0.0/24] }
lans:
  office:
    range: 10.36.0.0/24
    router: office-router
    hosts:
      printer: { ip: 10.36.0.15, listen: [{ tcp: 9100 }, { udp: 9100 }, { tcp: 22 }] }
  depot:
    range: 10.37.0.0/24
    router: depot-router
    hosts:
      scale: { ip: 10.37.0.9, listen: [{ tcp: 9100 }] }
`,
	project.PolicyFile: `// Synthetic.
{
	"groups": {"group:office": ["alice@example.com"]},
	"tagOwners": {"tag:router": ["autogroup:admin"]},
	"autoApprovers": {"routes": {"10.36.0.0/24": ["autogroup:admin"], "10.39.0.0/24": ["bob@example.com"]}},
	// One rule for what's behind all four: 10.36 to 10.39.
	"grants": [{"src": ["group:office"], "dst": ["10.36.0.0/14"], "ip": ["tcp:9100", "udp:9100"]}],
}
`,
	project.TFVarsFile: `devices = {
  office-router = { tags = ["tag:router"], routes = ["10.36.0.0/24"] }
  depot-router  = { tags = ["tag:router"] }
  spare-router  = { tags = ["tag:router"], routes = ["10.38.0.0/24"] }
}
`,
	"tofu/" + tofu.ModuleFile: string(tofu.Current().Module),
	"tests/routes.yaml": `version: 1
tests:
  - { name: the office can print, from: group:office, to: printer, port: 9100, probe: tcp, expect: allow }
  - { name: the office can print over UDP, from: group:office, to: printer, port: 9100, probe: udp, expect: allow }
  - { name: guest can't print, from: guest, to: printer, port: 9100, probe: tcp, expect: deny }
  - { name: guest can't print over UDP, from: guest, to: printer, port: 9100, probe: udp, expect: deny }
  - { name: nobody opens the printer's shell, from: laptop, to: printer, port: 22, expect: deny }
  - { name: the depot isn't on, from: laptop, to: scale, port: 9100, expect: allow }
`,
}

// routesResults is what must become of each test (became).
var routesResults = map[string]string{
	"the office can print":             "PASS",
	"the office can print over UDP":    "PASS",
	"guest can't print":                "PASS, by laptop",
	"guest can't print over UDP":       "PASS, by laptop",
	"nobody opens the printer's shell": "PASS, by office-router on the LAN",
	"the depot isn't on":               "UNKNOWN, because route-not-enabled",
}

// depotMarker is the port of a marker that the engine doesn't give: scale's, whose
// route is off. It's outside the range that the engine takes its own from. Without
// it, nothing would show whether depot-router gets a marker.
const depotMarker = 40999

func withDepotMarker(t *testing.T, lowered []byte) []byte {
	t.Helper()
	scale := engine.Served{LANNode: engine.LANNode{Name: "scale", IPv4: netip.MustParseAddr("10.37.0.9")}}
	marked, _, err := engine.WithMachineMarkers(lowered, depotMarker, []engine.Served{scale})
	if err != nil {
		t.Fatal(err)
	}
	return marked
}

func routesProject(t *testing.T) *project.Project {
	t.Helper()
	dir := t.TempDir()
	for file, text := range routesFiles {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// routeSteps are the steps, on a lab that runs routesFiles.
type routeSteps struct {
	lab     *Lab
	sb      sandbox.Sandbox
	project *project.Project
	low     engine.Lowering
}

// run runs every step, whatever failed before it.
func (s *routeSteps) run(ctx context.Context, t *testing.T) {
	t.Run("TestEachRouterServesWhatTofuLists", func(t *testing.T) { s.eachRouterServes(ctx, t) })
	guards := func(t *testing.T) {
		if err := engine.CheckGuards(ctx, s.sb, s.lab.nodes, s.lab.lans); err != nil {
			t.Error(s.said(err))
		}
	}
	t.Run("TestEveryDeviceHasTheGuard", guards)
	t.Run("TestTheRoutesSuite", func(t *testing.T) {
		runSuite(ctx, t, s.sb, s.lab, s.project, s.low, routesResults, false)
	})
	t.Run("TestItStillHolds", func(t *testing.T) {
		if err := s.lab.StillHolds(ctx); err != nil {
			t.Error(s.said(err))
		}
		s.eachRouterServes(ctx, t)
		guards(t)
	})
	if t.Failed() {
		for _, n := range s.lab.nodes {
			nm, err := s.lab.Netmap(ctx, n)
			if err != nil {
				t.Logf("%s: %s", n.Name, s.said(err))
				continue
			}
			t.Log(sshlogins.Clean(fmt.Sprintf("%s has the routes %v on, and the filter %+v", n.Name, nm.Routes, nm.Filter.Rules), s.lab.nodes))
		}
	}
}

// eachRouterServes holds each router's own filter and network map to what tofu/ lists.
func (s *routeSteps) eachRouterServes(ctx context.Context, t *testing.T) {
	laptop := s.lab.nodes[slices.IndexFunc(s.lab.nodes, func(n engine.Node) bool { return n.Name == "laptop" })]
	for _, r := range []struct {
		router, route, machine string
		marker                 uint16
		want                   *wait[behind]
	}{
		{"office-router", "10.36.0.0/24", "10.36.0.15", s.lab.machineMarker, serves},
		{"depot-router", "10.37.0.0/24", "10.37.0.9", depotMarker, servesNothing},
		{"spare-router", "10.38.0.0/24", "10.38.0.9", s.lab.machineMarker, leads}, // so the rule isn't about office-router's alone
		{"guest", "10.39.0.0/24", "10.39.0.9", s.lab.machineMarker, nil},          // for the log: does an approver turn it on?
	} {
		i := slices.IndexFunc(s.lab.nodes, func(n engine.Node) bool { return n.Name == r.router })
		read := func(ctx context.Context) (behind, error) {
			nm, err := s.lab.Netmap(ctx, s.lab.nodes[i])
			return behindIn(nm, laptop.IPv4, r.route, r.machine, r.marker), err
		}
		began := time.Now()
		var got behind
		var err error
		if r.want == nil {
			got, err = read(ctx)
		} else {
			got, err = waitFor(ctx, r.want, 15*time.Second, read)
		}
		if err != nil {
			t.Errorf("%s: %s", r.router, s.said(err))
		}
		t.Logf("%s shows %+v for %s after %s", r.router, got, r.route, time.Since(began).Round(time.Millisecond))
	}
}

// said is an error for the log, with each device's name for its addresses.
func (s *routeSteps) said(err error) string { return sshlogins.Clean(said(err), s.lab.nodes) }
