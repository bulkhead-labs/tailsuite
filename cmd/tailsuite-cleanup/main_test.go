package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/cleanup"
)

// Structural test of the cleanup runner against a fake API server: it
// proves the request flow, not real Tailscale behaviour (decision 0001).

type cleanupFake struct {
	mu        sync.Mutex
	tailnets  []map[string]any
	listCalls int
	deletes   []string
	tokenWith []string
	delete503 bool
}

func newCleanupServer(t *testing.T, f *cleanupFake) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.URL.Path == "/api/v2/oauth/token":
			vals, _ := url.ParseQuery(string(body))
			tn := vals.Get("tailnet")
			if tn != "" {
				f.tokenWith = append(f.tokenWith, tn)
			}
			if vals.Get("client_id") != "cleanup-id" || vals.Get("client_secret") != "cleanup-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			tok := "tok-org"
			if tn != "" {
				tok = "tok-" + tn
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 3600})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/organizations/-/tailnets":
			f.listCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"tailnets": f.tailnets})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/tailnet/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v2/tailnet/")
			if r.Header.Get("Authorization") != "Bearer tok-"+id {
				t.Errorf("delete auth = %q, want token for %s", r.Header.Get("Authorization"), id)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if f.delete503 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message":"try later cleanup-secret"}`))
				return
			}
			f.deletes = append(f.deletes, id)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runCleanup(t *testing.T, baseURL string, env map[string]string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), func(k string) string { return env[k] }, baseURL, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCleanupRunnerWithFakeAPI(t *testing.T) {
	old := "2026-12-20T00:00:00Z"
	now := "2026-12-21T12:00:00Z"
	_ = now
	f := &cleanupFake{tailnets: []map[string]any{
		{"id": "T-orig", "displayName": "company.example", "createdAt": "2025-01-01T00:00:00Z"},
		// Named like a throwaway too: explicit ID/name protection, not the
		// prefix, must keep both originals untouched.
		{"id": "T-orig2", "displayName": "tailsuite-deadbeef", "createdAt": "2020-01-01T00:00:00Z"},
		{"id": "T-old", "displayName": "tailsuite-0123abcd", "createdAt": "2020-01-01T00:00:00Z"},
		{"id": "T-young", "displayName": "tailsuite-11112222", "createdAt": "2099-01-01T00:00:00Z"},
		{"id": "T-bad", "displayName": "other-0123abcd", "createdAt": old},
	}}
	srv := newCleanupServer(t, f)
	env := map[string]string{
		cleanup.EnvClientID:             "cleanup-id",
		cleanup.EnvClientSecret:         "cleanup-secret",
		cleanup.EnvProtectedTailnetID:   "T-orig2",
		cleanup.EnvProtectedTailnetName: "company.example",
	}
	code, out, errOut := runCleanup(t, srv.URL, env)
	if code != 0 {
		t.Fatalf("cleanup exit %d: %s\n%s", code, out, errOut)
	}
	if len(f.deletes) != 1 || f.deletes[0] != "T-old" {
		t.Errorf("deletes = %v, want only T-old", f.deletes)
	}
	if len(f.tokenWith) != 1 || f.tokenWith[0] != "T-old" {
		t.Errorf("token exchange tailnet params = %v, want [T-old]", f.tokenWith)
	}
	if f.listCalls != 2 {
		t.Errorf("list calls = %d, want initial + relist for the one candidate", f.listCalls)
	}
	if !strings.Contains(out, "deleted 1") || strings.Contains(out, "cleanup-secret") {
		t.Errorf("stdout = %q", out)
	}
	if strings.Contains(out+errOut, "cleanup-secret") || strings.Contains(out+errOut, "cleanup-id") {
		t.Errorf("output leaks a secret: %q / %q", out, errOut)
	}
}

func TestCleanupRunnerMissingSecrets(t *testing.T) {
	code, out, errOut := runCleanup(t, "http://127.0.0.1:1", map[string]string{cleanup.EnvClientID: "only-id"})
	if code != exitCouldNotRun || !strings.Contains(errOut, cleanup.EnvClientID) || !strings.Contains(errOut, cleanup.EnvClientSecret) {
		t.Errorf("missing secrets: exit %d %q %q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "only-id") {
		t.Errorf("output printed the client ID: %q", out+errOut)
	}
}

func TestCleanupRunnerFailsNonzeroWhenDeleteFails(t *testing.T) {
	f := &cleanupFake{
		tailnets: []map[string]any{
			{"id": "T-old", "displayName": "tailsuite-0123abcd", "createdAt": "2020-01-01T00:00:00Z"},
		},
		delete503: true,
	}
	srv := newCleanupServer(t, f)
	code, out, errOut := runCleanup(t, srv.URL, map[string]string{
		cleanup.EnvClientID:             "cleanup-id",
		cleanup.EnvClientSecret:         "cleanup-secret",
		cleanup.EnvProtectedTailnetName: "company.example",
	})
	if code != exitFailed {
		t.Fatalf("failed delete exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "failed 1") || !strings.Contains(errOut, "T-old") {
		t.Errorf("output: %q / %q", out, errOut)
	}
	if strings.Contains(out+errOut, "cleanup-secret") {
		t.Errorf("output leaks secret: %q / %q", out, errOut)
	}
}

func TestCleanupRunnerRequiresProtectedTailnet(t *testing.T) {
	f := &cleanupFake{tailnets: []map[string]any{
		{"id": "T-orig", "displayName": "tailsuite-deadbeef", "createdAt": "2020-01-01T00:00:00Z"},
	}}
	srv := newCleanupServer(t, f)
	code, out, errOut := runCleanup(t, srv.URL, map[string]string{
		cleanup.EnvClientID:     "cleanup-id",
		cleanup.EnvClientSecret: "cleanup-secret",
	})
	if code != exitCouldNotRun || !strings.Contains(errOut, cleanup.EnvProtectedTailnetID) || !strings.Contains(errOut, cleanup.EnvProtectedTailnetName) {
		t.Fatalf("missing protection: exit %d, %q / %q", code, out, errOut)
	}
	if len(f.deletes) != 0 || f.listCalls != 0 {
		t.Errorf("cleanup touched the API without explicit protection: deletes %v, lists %d", f.deletes, f.listCalls)
	}
}

func TestCleanupRunnerProtectedListsAndMinAgeOverride(t *testing.T) {
	recent := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)
	f := &cleanupFake{tailnets: []map[string]any{
		{"id": "T-keep1", "displayName": "tailsuite-aaaa0001", "createdAt": "2020-01-01T00:00:00Z"},
		{"id": "T-keep2", "displayName": "tailsuite-aaaa0002", "createdAt": "2020-01-01T00:00:00Z"},
		{"id": "T-recent", "displayName": "tailsuite-bbbb0001", "createdAt": recent},
	}}
	srv := newCleanupServer(t, f)
	env := map[string]string{
		cleanup.EnvClientID:             "cleanup-id",
		cleanup.EnvClientSecret:         "cleanup-secret",
		cleanup.EnvProtectedTailnetID:   "T-keep1, T-keep2",
		cleanup.EnvProtectedTailnetName: "company.example,",
		cleanup.EnvMinAge:               "1m",
	}
	code, out, errOut := runCleanup(t, srv.URL, env)
	if code != 0 {
		t.Fatalf("cleanup exit %d: %s\n%s", code, out, errOut)
	}
	if len(f.deletes) != 1 || f.deletes[0] != "T-recent" {
		t.Errorf("deletes = %v, want only the recent but now-old-enough tailnet", f.deletes)
	}
}

func TestCleanupRunnerRejectsBadMinAge(t *testing.T) {
	env := map[string]string{
		cleanup.EnvClientID:             "cleanup-id",
		cleanup.EnvClientSecret:         "cleanup-secret",
		cleanup.EnvProtectedTailnetName: "company.example",
		cleanup.EnvMinAge:               "soon",
	}
	code, _, errOut := runCleanup(t, "http://127.0.0.1:1", env)
	if code != exitCouldNotRun || !strings.Contains(errOut, cleanup.EnvMinAge) {
		t.Errorf("bad min age: exit %d, %q", code, errOut)
	}
	env[cleanup.EnvMinAge] = "0s"
	code, _, errOut = runCleanup(t, "http://127.0.0.1:1", env)
	if code != exitCouldNotRun || !strings.Contains(errOut, cleanup.EnvMinAge) {
		t.Errorf("zero min age: exit %d, %q", code, errOut)
	}
}
