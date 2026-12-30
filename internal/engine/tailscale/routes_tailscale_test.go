//go:build tailscale

package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// TestSubnetRoutes proves paths to machines behind subnet routers on one throwaway
// tailnet (#234), by the same steps as TestTailscaleCopyRoutesOnHeadscale. It answers
// what only real Tailscale can:
//
//   - whether the project's own module turns a route on;
//   - whether a machine's marker reaches its router's filter in time;
//   - whether the marker and the route stay away where tofu/ doesn't list the route;
//   - whether the guard holds on devices with a real way out. It asks their kernels,
//     and sends nothing past a LAN.
//
// Every step runs, whatever failed before it. It needs TAILSCALE_OAUTH_CLIENT_ID/SECRET,
// Docker and OpenTofu.
func TestSubnetRoutes(t *testing.T) {
	creds := orgCreds(t)
	if _, err := exec.LookPath("tofu"); err != nil {
		// Not a skip: the run would pass with nothing proven.
		t.Fatal("OpenTofu (tofu) isn't in PATH")
	}
	// The logins' tests come after this one.
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, 5*time.Minute, 5*time.Minute+formsBound))
	defer cancel()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := routesProject(t)
	low, err := Lower(p.Tailnet)
	if err := errors.Join(err, low.Err()); err != nil {
		t.Fatal(err)
	}
	plan := engine.PlanEveryDevice(p.Tailnet)
	e := New(Config{Sandbox: sb, Agent: buildAgent(t), Org: creds, ProjectDir: p.Dir})
	l, err := e.newLab(plan, low)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := l.Teardown(ctx); err != nil {
			t.Errorf("teardown: %s", said(err))
		}
		_ = sb.Close()
	})
	began := time.Now()
	err = l.start(ctx, plan, withDepotMarker(t, low.Policy), e.cfg.Agent)
	t.Logf("the lab started in %s", time.Since(began).Round(100*time.Millisecond))
	if err != nil {
		t.Errorf("starting the lab: %s", said(err))
		// One that isn't ready has its policy, and what it holds instead says why.
		if !errors.Is(err, engine.ErrNotReady) {
			return
		}
	}
	// What the API says of each route, beside what its router shows.
	for _, d := range plan.Devices {
		if len(d.Routes.Advertised) == 0 {
			continue
		}
		raw, err := do(ctx, l.client.baseURL, l.client.http, l.client.auth, http.MethodGet, "/api/v2/device/"+url.PathEscape(l.deviceIDs[d.Name])+"/routes", nil, "", "application/json", requestTimeout)
		var routes struct{ AdvertisedRoutes, EnabledRoutes []string }
		if err == nil {
			err = json.Unmarshal(raw.body, &routes)
		}
		if err != nil {
			t.Errorf("the API on %s's routes: %s", d.Name, said(err))
		}
		t.Logf("the API says that %s advertises %v, with %v on", d.Name, routes.AdvertisedRoutes, routes.EnabledRoutes)
	}
	(&routeSteps{lab: l, sb: sb, project: p, low: low}).run(ctx, t)
}
