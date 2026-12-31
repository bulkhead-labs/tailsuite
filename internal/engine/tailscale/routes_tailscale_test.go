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
	needTofu(t)
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, routesBound, afterRoutes))
	defer cancel()
	p := routesProject(t)
	low, err := Lower(p.Tailnet)
	if err := errors.Join(err, low.Err()); err != nil {
		t.Fatal(err)
	}
	plan, agent := engine.PlanEveryDevice(p.Tailnet), buildAgent(t)
	l := unstarted(ctx, t, Config{Agent: agent, Org: creds, ProjectDir: p.Dir}, plan, low)
	began := time.Now()
	err = l.start(ctx, plan, withDepotMarker(t, low.Policy), agent)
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
	(&routeSteps{lab: l, sb: l.sb, project: p, low: low}).run(ctx, t)
}

// TestNoApproverIsLeft asks whether Tailscale's API saves the engine's copy of a policy
// when no approver is left in it (emptyApprovers), and fails if it doesn't. It asks as a
// run does: the engine starts a lab for a project with that policy, and OpenTofu saves
// the copy. Each lab has a tailnet of its own, apart from the one of TestSubnetRoutes. It
// needs what that test needs.
func TestNoApproverIsLeft(t *testing.T) {
	creds := orgCreds(t)
	needTofu(t)
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, approversBound, afterApprovers))
	t.Cleanup(cancel) // not deferred: the labs start once this function has returned
	agent := buildAgent(t)
	for _, c := range emptyApprovers {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			low := lower(t, c.policy)
			plan := engine.LabPlan{Devices: []engine.PlanDevice{
				{Name: "laptop", User: "alice@example.com"},
				{Name: "office-router", Tags: []string{"tag:router"}},
			}}
			dir := writeProjectWith(t, "devices = {\n  office-router = { tags = [\"tag:router\"] }\n}\n", c.policy)
			l := unstarted(ctx, t, Config{Agent: agent, Org: creds, ProjectDir: dir}, plan, low)
			err := l.start(ctx, plan, low.Policy, agent)
			if err == nil {
				t.Logf("the API saved a copy whose autoApprovers are %s, and its lab got ready", c.copied)
				return
			}
			t.Errorf("a lab with a copy whose autoApprovers are %s: %s", c.copied, said(err))
			if l.client == nil {
				return
			}
			// Something else may have stopped it, and the API can still answer.
			if err := save(l.client)(ctx, low.Policy); err != nil {
				t.Errorf("asked without OpenTofu, the API doesn't save that copy: %s", said(err))
			} else {
				t.Log("asked without OpenTofu, the API saves that copy")
			}
		})
	}
}

func needTofu(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("tofu"); err != nil {
		// Not a skip: the run would pass with nothing proven.
		t.Fatal("OpenTofu (tofu) isn't in PATH")
	}
}

// unstarted is one of the engine's own labs, for a throwaway tailnet, before it starts.
// What it starts goes with the test.
func unstarted(ctx context.Context, t *testing.T, cfg Config, plan engine.LabPlan, low engine.Lowering) *Lab {
	t.Helper()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sb.Close() })
	cfg.Sandbox = sb
	l, err := New(cfg).newLab(plan, low)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := l.Teardown(ctx); err != nil {
			t.Errorf("teardown: %s", said(err))
		}
	})
	return l
}
