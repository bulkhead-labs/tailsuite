//go:build tailscale

package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/portforms"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// TestPortForms proves every port and protocol form the docs give on one
// throwaway tailnet, by the same table and the same check as headscale's test
// of that name (0055). The engine starts the lab as a run does, and each
// round's policy is then set through the API. It needs
// TAILSCALE_OAUTH_CLIENT_ID/SECRET, Docker and OpenTofu.
func TestPortForms(t *testing.T) {
	creds := orgCreds(t)
	if _, err := exec.LookPath("tofu"); err != nil {
		// Not a skip: the nightly job would pass with nothing proven.
		t.Fatal("OpenTofu (tofu) isn't in PATH")
	}
	// Under go test's own 10 minutes, so that the tailnet is always deleted.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sb.Close() }()

	var plan engine.LabPlan
	values := "devices = {\n"
	for _, d := range portforms.Devices() {
		plan.Devices = append(plan.Devices, engine.PlanDevice{Name: d, Tags: []string{portforms.Tag(d)}})
		values += fmt.Sprintf("  %s = { tags = [%q] }\n", d, portforms.Tag(d))
	}
	// lowered is the engine's copy: the policy goes through Lower, as a run's
	// does.
	lowered := func(src []byte) (engine.Lowering, error) {
		low, err := Lower(tailnet(t, string(src)))
		return low, errors.Join(err, low.Err())
	}
	first := portforms.Policy(nil)
	low, err := lowered(first)
	if err != nil {
		t.Fatal(err)
	}
	e := New(Config{Sandbox: sb, Agent: buildAgent(t), Org: creds, ProjectDir: writeProjectWith(t, values+"}\n", string(first))})
	started, err := e.Start(ctx, plan, low)
	if err != nil {
		t.Fatal(err)
	}
	l := started.(*Lab)
	client := l.client
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := l.Teardown(tctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
	}()
	byName := map[string]engine.Node{}
	nodes := map[string]portforms.Node{}
	for _, n := range l.Nodes() {
		byName[n.Name] = n
		nodes[n.Name] = portforms.Node{Sandbox: n.Sandbox, IPv4: n.IPv4}
	}

	portforms.Check(ctx, t, portforms.Lab{
		Sandbox: sb,
		Nodes:   nodes,
		Valid: func(ctx context.Context, src []byte) error {
			low, err := lowered(src)
			if err != nil {
				return err
			}
			v, err := validate(ctx, client, low.Policy)
			if err == nil && !v.Valid {
				err = errors.New(v.String())
			}
			return err
		},
		Apply: func(ctx context.Context, src []byte) error {
			low, err := lowered(src)
			if err != nil {
				return err
			}
			var current []engine.Filter
			for _, n := range l.Nodes() {
				f, err := l.CompiledFilter(ctx, n)
				if err != nil {
					return err
				}
				current = append(current, f)
			}
			port, err := engine.NewMarkerPort(current)
			if err != nil {
				return err
			}
			withMarker, _, err := engine.WithMarker(low.Policy, port)
			if err != nil {
				return err
			}
			if err := patiently(ctx, func() (int, error) {
				err := client.SetPolicy(ctx, withMarker)
				var ae *APIError
				if errors.As(err, &ae) {
					return ae.Status, err
				}
				return 0, err
			}); err != nil {
				return err
			}
			return l.WaitReady(ctx, port)
		},
		Filter: func(ctx context.Context, name string) (engine.Filter, error) {
			return l.CompiledFilter(ctx, byName[name])
		},
	}, portforms.Cases())

	portforms.LogBadRules(t, func(src []byte) string {
		switch v, err := validate(ctx, client, src); {
		case err != nil:
			return "no answer: " + err.Error()
		case v.Valid:
			return "taken"
		default:
			return "rejected: " + strings.TrimSpace(v.String())
		}
	})
}

// validate asks Tailscale whether it takes a policy. An error is no answer:
// the API was busy or down, which says nothing about the policy.
func validate(ctx context.Context, client *TailnetAPI, pol []byte) (Validation, error) {
	var v Validation
	err := patiently(ctx, func() (int, error) {
		var err error
		if v, err = client.ValidatePolicy(ctx, pol); err == nil && busy(v.Status) {
			err = errors.New(v.String())
		}
		return v.Status, err
	})
	return v, err
}

func busy(status int) bool {
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

// patiently makes an API request again while the API is busy, a few times.
func patiently(ctx context.Context, do func() (status int, err error)) error {
	for wait := time.Second; ; wait *= 2 {
		status, err := do()
		if err == nil || !busy(status) || wait > 8*time.Second {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}
