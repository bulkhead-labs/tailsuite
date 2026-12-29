//go:build tailscale && unix

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
)

// realTailscaleOrgID/Secret are read before TestMain clears the environment
// for unit tests, so a tagged test can restore them for its own run.
var (
	realTailscaleOrgID     = os.Getenv("TAILSCALE_OAUTH_CLIENT_ID")
	realTailscaleOrgSecret = os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET")
)

// runCmdCtx is runCmd with a context, so the test can bound a whole lab run.
func runCmdCtx(ctx context.Context, t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(ctx, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestExportTofuTailscaleRoundTrip is the real-credential Tailscale round
// trip (#10, decision 0044): the same flow as the headscale round trip, with
// OpenTofu applying the exported module in tailsuite's run directory on a
// throwaway tailnet. It creates and tears down one tailnet per lab, two in
// all, and skips when the test organization's credentials, OpenTofu or the
// embedded node agent are absent. No workflow runs it: the nightly proves the
// same round trip with the built binary, in the journey's
// export_tofu_roundtrip step (decision 0046). CI only vets this file.
func TestExportTofuTailscaleRoundTrip(t *testing.T) {
	if realTailscaleOrgID == "" || realTailscaleOrgSecret == "" {
		t.Skip("real Tailscale credentials not set (TAILSCALE_OAUTH_CLIENT_ID/SECRET); structural tests are the per-PR proof")
	}
	if _, err := exec.LookPath("tofu"); err != nil {
		t.Skip("OpenTofu (tofu) isn't in PATH")
	}
	if len(agentbin.Embedded()) == 0 {
		t.Skip("this build carries no embedded node agent: run go generate ./internal/agentbin")
	}
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", realTailscaleOrgID)
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", realTailscaleOrgSecret)
	// Two labs in sequence: each test starts its own lab and tears it down.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	source := initProject(t)
	t.Cleanup(func() {
		if st, ok, _ := readState(source); ok {
			runCmdCtx(context.Background(), t, "down", "--run", st.Run)
		}
	})

	code, out, errOut := runCmdCtx(ctx, t, "test", "--dir", source, "--engine", "tailscale", "--json")
	if code != 0 {
		t.Fatalf("baseline tailscale test on the source project: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	baseline := roundTripResults(t, out)
	if baseline.Summary.Pass == 0 || baseline.Summary.Fail != 0 {
		t.Fatalf("the template's baseline suite on Tailscale: %+v", baseline.Summary)
	}

	fresh := freshRoundTripCopy(t, source)
	code, out, errOut = runCmdCtx(ctx, t, "export", "tofu", "--dir", source, fresh)
	if code != 0 {
		t.Fatalf("export tofu: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(fresh, "tofu", "tailsuite.tf")); err != nil {
		t.Fatalf("exported module: %v", err)
	}
	code, out, errOut = runCmdCtx(ctx, t, "test", "--dir", fresh, "--engine", "tailscale", "--json")
	if code != 0 {
		t.Fatalf("round-trip tailscale test on the fresh project: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	got := roundTripResults(t, out)
	checkSameResults(t, &baseline, &got)
	roundTripStructure(t, source, fresh)
}
