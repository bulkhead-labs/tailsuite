//go:build tailscale

package tailscale

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/portforms"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// TestPortFormsRefused logs what Tailscale makes of each rule tailsuite
// refuses (0055). It has a throwaway tailnet of its own, with no device, so
// that nothing that happens to TestPortForms can lose the answers, and they
// can't use up its time. `-run TestPortForms` runs both.
func TestPortFormsRefused(t *testing.T) {
	creds := orgCreds(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	portforms.LogBadRules(ctx, t, ask(emptyTailnet(ctx, t, creds)))
}

// emptyTailnet creates a throwaway tailnet with no device, which goes with the test.
func emptyTailnet(ctx context.Context, t *testing.T, creds OAuthClient) *TailnetAPI {
	t.Helper()
	org, err := NewOrgAPI(DefaultBaseURL, nil, creds)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := sandbox.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	tn, err := org.CreateTailnet(ctx, "tailsuite-"+runID)
	if err != nil {
		t.Fatalf("creating the tailnet: %s", said(err))
	}
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := client.DeleteTailnet(tctx); err != nil && !IsNotFound(err) {
			t.Errorf("deleting the tailnet: %s", said(err))
		}
	})
	return client
}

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
	ctx, cancel := context.WithTimeout(context.Background(), testLimit(t, 12*time.Minute, 0))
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
	first := portforms.Policy(nil)
	low, err := Lower(tailnet(t, string(first)))
	if err := errors.Join(err, low.Err()); err != nil {
		t.Fatal(err)
	}
	e := New(Config{Sandbox: sb, Agent: buildAgent(t), Org: creds, ProjectDir: writeProjectWith(t, values+"}\n", string(first))})
	started, err := e.Start(ctx, plan, low)
	if err != nil {
		t.Fatal(err)
	}
	l := started.(*Lab)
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
		Marker:  l.Marker(),
		Lower: func(src []byte) ([]byte, error) {
			low, err := Lower(tailnet(t, string(src)))
			return low.Policy, errors.Join(err, low.Err())
		},
		Ask: ask(l.client),
		Set: save(l.client),
		Netmap: func(ctx context.Context, name string) (engine.Netmap, error) {
			return l.Netmap(ctx, byName[name])
		},
	}, portforms.Cases())
}
