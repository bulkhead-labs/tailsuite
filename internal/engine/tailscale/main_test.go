package tailscale

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine/publiclog"
)

// With credentials for real Tailscale, all that these tests print is cleaned on its
// way to the log, which is public.
func TestMain(m *testing.M) { os.Exit(publiclog.Main(m.Run)) }

// leaking tells TestTheLogIsClean that it's the inner run, which prints what a careless
// test would.
const leaking = "TAILSUITE_TEST_LEAKING"

// These tests' own binary, run with credentials as a branch run runs it, prints
// nothing that identifies the tailnet or lets somebody into it, though a test logs its
// errors as they are and fails. All the rest is there, and so is the exit code.
func TestTheLogIsClean(t *testing.T) {
	if os.Getenv(leaking) != "" {
		leak(t)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTheLogIsClean$", "-test.v") //nolint:gosec // G204: this test's own binary
	cmd.Env = append(os.Environ(), leaking+"=1", "TAILSCALE_OAUTH_CLIENT_ID=org-client", "TAILSCALE_OAUTH_CLIENT_SECRET=org-SECRET")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("it ended with %v, want the exit code of a failed test", err)
	}
	for _, secret := range []string{"org-client", "SECRET", "odd-tailnet", "odd-name", "odd-device", "tailnet-client", "T1234CNTRL", "100.64.0.7", "fd7a:"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Errorf("the log has %s", secret)
		}
	}
	for _, want := range []string{"=== RUN   TestTheLogIsClean", "status 400: no tag in (hidden)", "to stdout: tskey-(hidden)", "to stderr: visit https://login.example.com/(hidden)", "the last line", "--- FAIL: TestTheLogIsClean", "\nFAIL\n"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("the log lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("the log:\n%s", out)
	}
}

// leak prints what the API said of a tailnet, by a scripted API and with IDs that no
// pattern knows, and what a node could say.
func leak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth/token"):
			_, _ = fmt.Fprint(w, `{"access_token": "access-SECRET", "expires_in": 3600}`)
		case strings.HasSuffix(r.URL.Path, "/tailnets"):
			_, _ = fmt.Fprint(w, `{"id": "odd-tailnet", "dnsName": "odd-name.example.com", "oauthClient": {"id": "tailnet-client", "secret": "client-SECRET"}}`)
		case strings.HasSuffix(r.URL.Path, "/devices"):
			_, _ = fmt.Fprint(w, `{"devices": [{"nodeId": "odd-device", "addresses": ["100.64.0.7", "fd7a:115c:a1e0::7"], "tags": ["tag:a"]}]}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"message": "no tag in T1234CNTRL"}`)
		}
	}))
	defer srv.Close()
	org, err := NewOrgAPI(srv.URL, nil, OAuthClient{ID: "org-client", Secret: "org-SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	tn, err := org.CreateTailnet(t.Context(), "tailsuite-0123abcd")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v, %+v", tn, *tn.OAuthClient)
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := client.ListDevices(t.Context())
	t.Logf("%+v, %v", devices, err)
	t.Error(client.SetPolicy(t.Context(), []byte("{}")))
	fmt.Println("to stdout: tskey-auth-k1-SECRET")
	fmt.Fprintln(os.Stderr, "to stderr: visit https://login.example.com/a/SECRET")
	t.Error("the last line")
}
