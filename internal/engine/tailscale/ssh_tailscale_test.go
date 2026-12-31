//go:build tailscale

package tailscale

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
)

// realLab is the engine's own lab, on a throwaway tailnet.
type realLab struct{ *Lab }

func (l realLab) set(ctx context.Context, marked []byte, port uint16) error {
	l.marker = port
	if err := save(l.client)(ctx, marked); err != nil {
		return errors.New(said(err)) // whoever logs it, without the tailnet's ID
	}
	return nil
}

// TestSSHLogins tries SSH logins on one throwaway tailnet, with Tailscale's own
// server, by the same steps as TestTailscaleCopyOnHeadscale (#222). The engine starts
// the lab as a run does, through OpenTofu, and each later policy is set through the
// API. Every step runs, whatever failed before it. It needs
// TAILSCALE_OAUTH_CLIENT_ID/SECRET, Docker and OpenTofu.
func TestSSHLogins(t *testing.T) {
	creds := orgCreds(t)
	if _, err := exec.LookPath("tofu"); err != nil {
		// Not a skip: the run would pass with nothing proven.
		t.Fatal("OpenTofu (tofu) isn't in PATH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, 12*time.Minute, formsBound+reportBound))
	defer cancel()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	values, err := os.ReadFile("../../suite/testdata/logins/tofu/tailnet.auto.tfvars")
	if err != nil {
		t.Fatal(err)
	}
	low, err := sshCopy(sshlogins.Policy)
	if err != nil {
		t.Fatal(err)
	}
	e := New(Config{Sandbox: sb, Agent: buildAgent(t), Org: creds, ProjectDir: writeProjectWith(t, string(values), sshlogins.Policy)})
	l, err := e.newLab(sshlogins.Plan(), low)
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
	err = l.start(ctx, sshlogins.Plan(), low.Policy, e.cfg.Agent)
	t.Logf("the lab started in %s", time.Since(began).Round(100*time.Millisecond))
	if err != nil {
		t.Errorf("starting the lab: %s", said(err))
		// One that isn't ready has its policy, and what it holds instead says why.
		if !errors.Is(err, engine.ErrNotReady) {
			return
		}
	}
	(&sshSteps{lab: realLab{l}, sb: sb}).run(ctx, t)
}

// TestSSHForms asks Tailscale's API about ssh rules, on a throwaway tailnet of its own
// with no device or user (askSSHForms). It fails when the API doesn't take one of the
// engine's copies that it hasn't saved before, SSH markers included (0065). The log also
// has what the API makes of each rule that no copy holds and that tailsuite has no answer
// about, as the rule is written; none of those fails it. It's the last test here to use
// the API, which holds saves back.
func TestSSHForms(t *testing.T) {
	creds := orgCreds(t)
	ctx, cancel := context.WithTimeout(t.Context(), testLimit(t, formsBound, 0))
	defer cancel()
	for _, problem := range askSSHForms(ctx, t, emptyTailnet(ctx, t, creds), savedRules(t), t.Logf) {
		t.Error(problem)
	}
}
