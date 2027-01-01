package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	tsengine "github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// engineFor returns a built engine by its name (0016, 0030). A capability
// or lowering needs no credentials or Docker.
func engineFor(name string) (engine.Engine, error) {
	switch name {
	case headscale.Name:
		return headscale.New(headscale.Config{}), nil
	case tsengine.Name:
		return tsengine.New(tsengine.Config{}), nil
	default:
		return nil, fmt.Errorf("no engine %q: there's headscale and tailscale", name)
	}
}

// checkEngine refuses an engine that isn't built.
func checkEngine(name string) error {
	_, err := engineFor(name)
	return err
}

// tailscaleCredentials reads the test organization's OAuth client (the
// tailnets scope) from the environment. It's needed for `up` and for a
// `test` that starts its own lab; attaching to a running lab is read-only
// and needs none.
func tailscaleCredentials() (tsengine.OAuthClient, error) {
	id := os.Getenv("TAILSCALE_OAUTH_CLIENT_ID")
	secret := os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET")
	if id == "" || secret == "" {
		return tsengine.OAuthClient{}, errors.New("the Tailscale engine needs TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET (the test organization's OAuth client)")
	}
	return tsengine.OAuthClient{ID: id, Secret: secret}, nil
}

// planFor is the lab an engine runs for a model: every device. Where the engine
// refuses subnet routes, it leaves them out: every path to a machine behind a
// router is REFUSED there, so no result could be about one. In the same way, the
// lab has an exit node only where the engine builds one, and not when two are on.
//
// The stand-in behind the exit node is on a block that's free in the project. Which
// ones Docker has is for freeBlock to ask, before a lab starts.
func planFor(e engine.Engine, t model.Tailnet) (engine.LabPlan, error) {
	plan := engine.PlanEveryDevice(t)
	if e.Capabilities().Support(engine.SubnetRoutes) == engine.Refused {
		plan = withoutRoutes(plan)
	}
	exit, on := suite.ExitNode(t)
	if exit == "" || len(on) > 1 || e.Capabilities().Support(engine.ExitNodes) == engine.Refused {
		return plan, nil
	}
	in, err := engine.PlanStandIn(exit, plan, nil)
	if err != nil {
		return engine.LabPlan{}, err
	}
	plan.Internet = &in
	return plan, nil
}

type startConfig struct {
	sandbox    sandbox.Sandbox
	agent      []byte
	projectDir string
	tofu       string
	org        tsengine.OAuthClient
}

// startLab starts a lab on the named engine. For tailscale, org must be
// the test organization's OAuth client and projectDir the project whose
// tofu/ the run directory is built from.
func startLab(ctx context.Context, e engine.Engine, cfg startConfig, plan engine.LabPlan, low engine.Lowering) (engine.Lab, error) {
	switch e.Name() {
	case headscale.Name:
		return headscale.New(headscale.Config{Sandbox: cfg.sandbox, Agent: cfg.agent}).Start(ctx, plan, low)
	case tsengine.Name:
		return tsengine.New(tsengine.Config{
			Sandbox:    cfg.sandbox,
			Agent:      cfg.agent,
			Org:        cfg.org,
			ProjectDir: cfg.projectDir,
			Tofu:       cfg.tofu,
		}).Start(ctx, plan, low)
	default:
		return nil, fmt.Errorf("no engine %q", e.Name())
	}
}

func attachLab(ctx context.Context, sb sandbox.Sandbox, engineName string, nodes []sandbox.Node, plan engine.LabPlan, st labState) (engine.Lab, error) {
	switch engineName {
	case headscale.Name:
		return headscale.New(headscale.Config{Sandbox: sb}).Attach(ctx, nodes, plan)
	case tsengine.Name:
		return tsengine.New(tsengine.Config{Sandbox: sb}).Attach(ctx, nodes, plan, st.Marker, st.MachineMarker)
	default:
		return nil, fmt.Errorf("no engine %q", engineName)
	}
}

func policyHash(pol []byte) string {
	sum := sha256.Sum256(pol)
	return hex.EncodeToString(sum[:])
}

// leftoverHint says how to remove what a failed teardown left behind. On
// Tailscale, down can't delete a leaked tailnet because its credentials
// never touch disk; the nightly cleanup job deletes it after the cleanup
// age (decision 0043).
func leftoverHint(engineName, runID string, byRun bool) string {
	down := "tailsuite down"
	if byRun {
		down = "tailsuite down --run " + runID
	}
	if engineName == tsengine.Name {
		return fmt.Sprintf("%s removes what's left of the Docker run; a leaked Tailscale tailnet is deleted by the nightly cleanup job (tailsuite-cleanup) once it is older than the cleanup age", down)
	}
	return down + " removes what's left"
}
