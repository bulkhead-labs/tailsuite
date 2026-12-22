package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// These are structural tests against httptest servers: they prove the
// request shapes, token handling and redaction of the client, NOT real
// Tailscale API behaviour (decision 0001). Real API proof needs the
// build-tagged integration test and the test organization's credentials.

type recordedRequest struct {
	method      string
	path        string
	query       string
	contentType string
	accept      string
	auth        string
	body        string
	form        url.Values
}

type fakeAPI struct {
	t      *testing.T
	mu     sync.Mutex
	reqs   []recordedRequest
	handle func(w http.ResponseWriter, r *http.Request, body []byte) bool
	tokens int
	srv    *httptest.Server
}

func newFakeAPI(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, body []byte) bool) *fakeAPI {
	t.Helper()
	f := &fakeAPI{t: t, handle: handle}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			t.Errorf("reading request body: %v", err)
			return
		}
		rec := recordedRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"),
			auth: r.Header.Get("Authorization"), body: string(body)}
		if strings.Contains(rec.contentType, "form-urlencoded") {
			vals, _ := url.ParseQuery(string(body))
			r.PostForm, r.Form = vals, vals
			rec.form = vals
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, rec)
		if r.URL.Path == "/api/v2/oauth/token" {
			f.tokens++
		}
		f.mu.Unlock()
		if r.URL.Path == "/api/v2/oauth/token" && f.handle == nil {
			writeToken(w, "tok-default", 3600)
			return
		}
		if f.handle != nil && f.handle(w, r, body) {
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) requests() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.reqs...)
}

func writeToken(w http.ResponseWriter, token string, expires int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": expires, "scope": "all",
	})
}

func TestOrgAPIRequestShapes(t *testing.T) {
	var tailnetTokenRequested int
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		switch {
		case r.URL.Path == "/api/v2/oauth/token":
			if r.PostForm.Get("tailnet") != "" {
				tailnetTokenRequested++
				writeToken(w, "tok-tailnet", 3600)
			} else if r.PostForm.Get("client_id") == "new-id" {
				writeToken(w, "tok-new", 3600)
			} else {
				writeToken(w, "tok-org", 3600)
			}
			return true
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/organizations/-/tailnets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "T123", "displayName": "tailsuite-0123abcd", "orgId": "o1", "dnsName": "tail123.ts.net",
				"createdAt":   "2026-12-21T00:00:00Z",
				"oauthClient": map[string]string{"id": "new-id", "secret": "new-secret"},
			})
			return true
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/organizations/-/tailnets":
			_ = json.NewEncoder(w).Encode(map[string]any{"tailnets": []map[string]any{
				{"id": "T123", "displayName": "tailsuite-0123abcd", "createdAt": "2026-12-21T00:00:00Z"},
				{"id": "T999", "displayName": "original.example", "createdAt": "2025-01-01T00:00:00Z"},
			}})
			return true
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/tailnet/"):
			w.WriteHeader(http.StatusOK)
			return true
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/acl"):
			w.Header().Set("Content-Type", "application/hujson")
			_, _ = w.Write([]byte(`{"grants": []} // synthetic`))
			return true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acl"):
			w.WriteHeader(http.StatusOK)
			return true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acl/validate"):
			w.WriteHeader(http.StatusOK) // empty body = valid
			return true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "k1", "key": "tskey-auth-synthetic"})
			return true
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/devices"):
			_ = json.NewEncoder(w).Encode(map[string]any{"devices": []map[string]any{
				{"id": "node-1", "nodeId": "n-1", "name": "server.tail123.ts.net", "hostname": "server", "addresses": []string{"100.64.0.5"}, "tags": []string{"tag:prod"}},
			}})
			return true
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/users"):
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{
				{"id": "u-1", "loginName": "alice@example.com", "displayName": "Alice", "role": "admin"},
			}})
			return true
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/settings"):
			_ = json.NewEncoder(w).Encode(map[string]any{"dnsName": "tail123.ts.net", "devicesApproval": false})
			return true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ip"):
			_ = json.NewEncoder(w).Encode(map[string]any{"nodeId": "n-1"})
			return true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tags"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			return true
		}
		return false
	})
	ctx := context.Background()
	org, err := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "org-id", Secret: "org-secret"})
	if err != nil {
		t.Fatal(err)
	}
	tn, err := org.CreateTailnet(ctx, "tailsuite-0123abcd")
	if err != nil {
		t.Fatal(err)
	}
	if tn.ID != "T123" || tn.OAuthClient == nil || tn.OAuthClient.Secret != "new-secret" {
		t.Fatalf("created = %+v", tn)
	}
	list, err := org.ListTailnets(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.SetPolicy(ctx, []byte(`{"grants":[]}`)); err != nil {
		t.Fatal(err)
	}
	v, err := client.ValidatePolicy(ctx, []byte(`{"grants":[]}`))
	if err != nil || !v.Valid {
		t.Fatalf("validate = %+v, %v", v, err)
	}
	key, err := client.CreateAuthKey(ctx, AuthKeyRequest{Tags: []string{"tag:prod"}, Expiry: 15 * time.Minute})
	if err != nil || key != "tskey-auth-synthetic" {
		t.Fatalf("key = %q, %v", key, err)
	}
	devices, err := client.ListDevices(ctx)
	if err != nil || len(devices) != 1 || devices[0].NodeID != "n-1" || devices[0].Hostname != "server" {
		t.Fatalf("devices = %+v, %v", devices, err)
	}
	users, err := client.ListUsers(ctx)
	if err != nil || len(users) != 1 || users[0].LoginName != "alice@example.com" || users[0].Role != "admin" {
		t.Fatalf("users = %+v, %v", users, err)
	}
	settings, err := client.GetSettings(ctx)
	if err != nil || settings["dnsName"] != "tail123.ts.net" {
		t.Fatalf("settings = %+v, %v", settings, err)
	}
	if err := client.SetDeviceIPv4(ctx, "n-1", "100.64.0.10"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeviceTags(ctx, "n-1", []string{"tag:prod", "tag:db"}); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteTailnet(ctx); err != nil {
		t.Fatal(err)
	}
	if err := org.DeleteTailnet(ctx, "T123"); err != nil {
		t.Fatal(err)
	}
	if tailnetTokenRequested != 1 {
		t.Errorf("expected one token request with tailnet param (cleanup delete), got %d", tailnetTokenRequested)
	}

	reqs := f.requests()
	var tokenReq *recordedRequest
	var createReq, getPolicy, setPolicy, validateReq, keyReq, listDev, listUsers, getSettings, ipReq, tagsReq, delOwn, delOrg *recordedRequest
	for i := range reqs {
		r := &reqs[i]
		switch {
		case r.path == "/api/v2/oauth/token" && r.form.Get("client_id") == "org-id" && r.form.Get("tailnet") == "":
			tokenReq = r
		case r.path == "/api/v2/oauth/token" && r.form.Get("client_id") == "new-id":
			// new tailnet client token
		case r.method == http.MethodPost && r.path == "/api/v2/organizations/-/tailnets":
			createReq = r
		case r.method == http.MethodGet && strings.HasSuffix(r.path, "/acl"):
			getPolicy = r
		case r.method == http.MethodPost && strings.HasSuffix(r.path, "/acl"):
			setPolicy = r
		case strings.HasSuffix(r.path, "/acl/validate"):
			validateReq = r
		case strings.HasSuffix(r.path, "/keys"):
			keyReq = r
		case strings.HasSuffix(r.path, "/devices"):
			listDev = r
		case strings.HasSuffix(r.path, "/users"):
			listUsers = r
		case strings.HasSuffix(r.path, "/settings"):
			getSettings = r
		case strings.HasSuffix(r.path, "/ip"):
			ipReq = r
		case strings.HasSuffix(r.path, "/tags"):
			tagsReq = r
		case r.method == http.MethodDelete && r.path == "/api/v2/tailnet/T123":
			if strings.Contains(r.auth, "tok-new") {
				delOwn = r
			} else {
				delOrg = r
			}
		}
	}
	if tokenReq == nil {
		t.Fatal("no org token request recorded")
	}
	if tokenReq.form.Get("client_secret") != "org-secret" || tokenReq.form.Get("grant_type") != "client_credentials" || tokenReq.form.Get("tailnet") != "" {
		t.Errorf("org token request = %+v (form %v)", tokenReq, tokenReq.form)
	}
	if createReq == nil || createReq.auth != "Bearer tok-org" || !strings.Contains(createReq.body, `"displayName":"tailsuite-0123abcd"`) {
		t.Errorf("create request = %+v", createReq)
	}
	if getPolicy == nil || getPolicy.auth != "Bearer tok-new" || getPolicy.accept != "application/hujson" || getPolicy.path != "/api/v2/tailnet/T123/acl" {
		t.Errorf("get policy = %+v", getPolicy)
	}
	if setPolicy == nil || setPolicy.contentType != "application/hujson" || setPolicy.body != `{"grants":[]}` {
		t.Errorf("set policy = %+v", setPolicy)
	}
	if validateReq == nil || validateReq.contentType != "application/hujson" || validateReq.body != `{"grants":[]}` {
		t.Errorf("validate = %+v", validateReq)
	}
	if keyReq == nil || !strings.Contains(keyReq.body, `"ephemeral":true`) || !strings.Contains(keyReq.body, `"preauthorized":true`) ||
		!strings.Contains(keyReq.body, `"reusable":false`) || !strings.Contains(keyReq.body, `"tags":["tag:prod"]`) ||
		!strings.Contains(keyReq.body, `"expirySeconds":900`) {
		t.Errorf("key request = %+v", keyReq)
	}
	if listDev == nil || listDev.auth != "Bearer tok-new" {
		t.Errorf("list devices = %+v", listDev)
	}
	if listUsers == nil || listUsers.path != "/api/v2/tailnet/T123/users" || listUsers.auth != "Bearer tok-new" {
		t.Errorf("list users = %+v", listUsers)
	}
	if getSettings == nil || getSettings.path != "/api/v2/tailnet/T123/settings" || getSettings.auth != "Bearer tok-new" {
		t.Errorf("get settings = %+v", getSettings)
	}
	if ipReq == nil || ipReq.path != "/api/v2/device/n-1/ip" || !strings.Contains(ipReq.body, `"ipv4":"100.64.0.10"`) {
		t.Errorf("ip request = %+v", ipReq)
	}
	if tagsReq == nil || tagsReq.path != "/api/v2/device/n-1/tags" || !strings.Contains(tagsReq.body, `"tags":["tag:prod","tag:db"]`) {
		t.Errorf("tags request = %+v", tagsReq)
	}
	if delOwn == nil || delOwn.auth != "Bearer tok-new" {
		t.Errorf("own delete = %+v", delOwn)
	}
	if delOrg == nil || delOrg.auth != "Bearer tok-tailnet" {
		t.Errorf("org delete = %+v", delOrg)
	}
}

func TestTokenCachingAndRefresh(t *testing.T) {
	f := newFakeAPI(t, nil)
	now := time.Now()
	org, err := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	org.auth.now = func() time.Time { return now }
	client, err := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret2"}, "T1")
	if err != nil {
		t.Fatal(err)
	}
	client.auth.now = func() time.Time { return now }
	// First call fetches a token; second uses the cache.
	_, _ = org.ListTailnets(context.Background())
	_, _ = org.ListTailnets(context.Background())
	if f.tokens != 1 {
		t.Errorf("tokens after two cached calls = %d, want 1", f.tokens)
	}
	// Advance past the one-hour expiry minus the skew.
	now = now.Add(2 * time.Hour)
	_, _ = org.ListTailnets(context.Background())
	if f.tokens != 2 {
		t.Errorf("tokens after expiry = %d, want 2", f.tokens)
	}
}

func Test401InvalidatesTokenAndRetriesOnce(t *testing.T) {
	var attempts int
	var tokenCalls int
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		switch {
		case r.URL.Path == "/api/v2/oauth/token":
			tokenCalls++
			if tokenCalls == 1 {
				writeToken(w, "tok-1", 3600)
			} else {
				writeToken(w, "tok-2", 3600)
			}
			return true
		case strings.HasSuffix(r.URL.Path, "/acl"):
			attempts++
			if r.Header.Get("Authorization") == "Bearer tok-1" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"expired"}`))
				return true
			}
			if r.Header.Get("Authorization") != "Bearer tok-2" {
				t.Errorf("retry auth = %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"grants":[]}`))
			return true
		}
		return false
	})
	org, _ := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret"})
	client, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret2"}, "T1")
	if _, err := client.GetPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || tokenCalls != 2 || f.tokens != 2 {
		t.Errorf("attempts %d tokenCalls %d tokens %d, want 2/2/2", attempts, tokenCalls, f.tokens)
	}
}

func TestCreate500IsNotRetriedAndNamesTheName(t *testing.T) {
	var creates int
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path == "/api/v2/oauth/token" {
			writeToken(w, "tok-secret", 3600)
			return true
		}
		if strings.HasSuffix(r.URL.Path, "/tailnets") {
			creates++
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"failed to create tailnet secret-secret-echo tok-secret"}`))
			return true
		}
		return false
	})
	org, _ := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret-secret-echo"})
	_, err := org.CreateTailnet(context.Background(), "tailsuite-0123abcd")
	if err == nil || !strings.Contains(err.Error(), "already exists") || !strings.Contains(err.Error(), "tailsuite-0123abcd") {
		t.Fatalf("create 500 = %v", err)
	}
	if creates != 1 {
		t.Errorf("create requests = %d, want 1 (no retry)", creates)
	}
	if strings.Contains(err.Error(), "secret-secret-echo") || strings.Contains(err.Error(), "tok-secret") {
		t.Errorf("error leaks a secret: %v", err)
	}
}

func Test429AndTimeoutErrorsAndRedaction(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path == "/api/v2/oauth/token" {
			writeToken(w, "tok-secret-x", 3600)
			return true
		}
		switch r.URL.Path {
		case "/api/v2/tailnet/T1/acl":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(strings.Repeat("secret-y ", 2000)))
			return true
		case "/api/v2/tailnet/T2/acl":
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return true
		case "/api/v2/tailnet/T3":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return true
		case "/api/v2/tailnet/T3/acl":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return true
		}
		return false
	})
	org, _ := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret-x"})
	client, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret-y"}, "T1")
	_, err := client.GetPolicy(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusTooManyRequests {
		t.Fatalf("429 = %v", err)
	}
	if len(ae.Body) > maxErrorBody+4 || !strings.HasSuffix(ae.Body, "…") {
		t.Errorf("error body isn't bounded: %d bytes", len(ae.Body))
	}
	if strings.Contains(err.Error(), "secret-y") || strings.Contains(err.Error(), "tok-secret-x") {
		t.Errorf("429 error leaks a secret: %v", err)
	}

	client2, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret-y"}, "T2")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := client2.GetPolicy(ctx); err == nil || strings.Contains(err.Error(), "secret-") {
		t.Errorf("timeout error = %v", err)
	}

	client3, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret-y"}, "T3")
	_, err = client3.GetPolicy(context.Background())
	if err == nil || IsNotFound(err) {
		t.Errorf("GET 404 = %v, IsNotFound should be false", err)
	}
	if err := client3.DeleteTailnet(context.Background()); !IsNotFound(err) {
		t.Errorf("DELETE 404 = %v, IsNotFound false", err)
	}
}

func TestValidatePolicyAnswers(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		valid  bool
		msg    string
	}{
		"empty 200 is valid": {http.StatusOK, "", true, ""},
		"empty object valid": {http.StatusOK, `{}`, true, ""},
		"failed tests":       {http.StatusOK, `{"message":"test(s) failed: want: Drop, got: Accept"}`, false, "test(s) failed"},
		"rejected":           {http.StatusBadRequest, `{"message":"invalid policy"}`, false, "invalid policy"},
		"server error":       {http.StatusInternalServerError, `{"message":"boom"}`, false, "boom"},
		"unrecognized":       {http.StatusOK, `not json`, false, "unrecognized"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if r.URL.Path == "/api/v2/oauth/token" {
					writeToken(w, "tok", 3600)
					return true
				}
				if strings.HasSuffix(r.URL.Path, "/acl/validate") {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					return true
				}
				return false
			})
			org, _ := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret"})
			client, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret2"}, "T1")
			v, err := client.ValidatePolicy(context.Background(), []byte(`{"tagOwners":{},"acls":[],"tests":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			if v.Valid != tc.valid || !strings.Contains(v.Message, tc.msg) {
				t.Errorf("validation = %+v, want valid=%v message %q", v, tc.valid, tc.msg)
			}
		})
	}
}

func TestTokenEndpointErrorRedactsSecretInMessage(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path != "/api/v2/oauth/token" {
			return false
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"bad client secret-x tskey-auth-synthetic"}`))
		return true
	})
	org, err := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret-x"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = org.ListTailnets(context.Background())
	if err == nil {
		t.Fatal("token error was swallowed")
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	for _, s := range []string{ae.Error(), ae.Message, ae.Body} {
		if strings.Contains(s, "secret-x") || strings.Contains(s, "tskey-auth-synthetic") {
			t.Errorf("token error leaks a secret: %q", s)
		}
	}
	if !strings.Contains(ae.Message, "[REDACTED]") || !strings.Contains(ae.Body, "[REDACTED]") {
		t.Errorf("token error wasn't redacted: %+v", ae)
	}
}

func TestValidatePolicyRedactsSecrets(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"unrecognized 200": {http.StatusOK, "not json secret-2 tskey-auth-synthetic"},
		"rejected 400":     {http.StatusBadRequest, `{"message":"bad secret-2 tskey-auth-synthetic"}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if r.URL.Path == "/api/v2/oauth/token" {
					writeToken(w, "tok", 3600)
					return true
				}
				if strings.HasSuffix(r.URL.Path, "/acl/validate") {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					return true
				}
				return false
			})
			org, _ := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret"})
			client, _ := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret-2"}, "T1")
			v, err := client.ValidatePolicy(context.Background(), []byte(`{"tagOwners":{},"acls":[],"tests":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{v.Message, v.Body, v.String()} {
				if strings.Contains(s, "secret-2") || strings.Contains(s, "tskey-auth-synthetic") {
					t.Errorf("validation leaks a secret: %+v (%q)", v, s)
				}
			}
			if !strings.Contains(v.Message, "[REDACTED]") {
				t.Errorf("validation message wasn't redacted: %+v", v)
			}
		})
	}
}
