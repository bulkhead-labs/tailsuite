package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is Tailscale's public API. Config.BaseURL overrides it
// for tests; a real lab uses this.
const DefaultBaseURL = "https://api.tailscale.com"

const (
	requestTimeout   = 60 * time.Second
	deleteTimeout    = 90 * time.Second
	maxResponseBody  = 4 << 20
	maxErrorBody     = 8 << 10
	userAgent        = "tailsuite"
	tokenRefreshSkew = 60 * time.Second
)

// OAuthClient is an OAuth client's ID and secret. Secrets stay in memory:
// never in errors, logs or state.
type OAuthClient struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

func (c OAuthClient) validate() error {
	if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Secret) == "" {
		return errors.New("both the OAuth client ID and secret are required")
	}
	return nil
}

// Tailnet is one tailnet in the organization, as the API returns it.
type Tailnet struct {
	ID          string       `json:"id"`
	DisplayName string       `json:"displayName"`
	OrgID       string       `json:"orgId"`
	DNSName     string       `json:"dnsName"`
	CreatedAt   time.Time    `json:"createdAt"`
	OAuthClient *OAuthClient `json:"oauthClient,omitempty"`
}

// APIError is a non-2xx response from Tailscale's API, with secrets
// redacted and the body bounded. Alpha error text isn't stable, so callers
// use Status, never Message, for decisions.
type APIError struct {
	Method  string
	Path    string
	Status  int
	Message string
	Body    string
}

// StatusCode returns the HTTP status, for callers that avoid importing
// this package's concrete error type (cleanup's IsNotFound).
func (e *APIError) StatusCode() int { return e.Status }

// NotFound says whether this was a 404 from deleting a tailnet. A 404
// from the token endpoint means the credential was refused, not that the
// tailnet is gone; callers must not treat that as success.
func (e *APIError) NotFound() bool {
	return e.Status == http.StatusNotFound && e.Method == http.MethodDelete && strings.HasPrefix(e.Path, "/api/v2/tailnet/")
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = strings.TrimSpace(e.Body)
	}
	if msg == "" {
		return fmt.Sprintf("tailscale API %s %s: status %d", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("tailscale API %s %s: status %d: %s", e.Method, e.Path, e.Status, msg)
}

// IsNotFound says whether err is a 404 from deleting a tailnet.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.NotFound()
}

var secretPattern = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)

// redact keeps secrets out of an error or log string. API responses can
// echo what was sent; no error may be the place that prints a credential.
func redact(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return secretPattern.ReplaceAllString(s, "tskey-[REDACTED]")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// tokenSource exchanges one OAuth client for API access tokens and
// refreshes them before expiry. It is safe for concurrent use.
type tokenSource struct {
	baseURL string
	http    *http.Client
	client  OAuthClient
	// tailnet is the optional target tailnet for an organization client
	// with the all scope (cleanup).
	tailnet string
	now     func() time.Time

	mu        sync.Mutex
	token     string
	refreshAt time.Time
}

func newTokenSource(baseURL string, hc *http.Client, client OAuthClient, tailnet string, now func() time.Time) *tokenSource {
	if now == nil {
		now = time.Now
	}
	return &tokenSource{baseURL: baseURL, http: hc, client: client, tailnet: tailnet, now: now}
}

func (s *tokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && s.now().Before(s.refreshAt) {
		return s.token, nil
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", s.client.ID)
	form.Set("client_secret", s.client.Secret)
	if s.tailnet != "" {
		form.Set("tailnet", s.tailnet)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.baseURL, "/")+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("tailscale: token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("tailscale: token request: %s", redact(err.Error(), s.client.Secret))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBody(resp.Body, maxResponseBody)
	if err != nil {
		return "", fmt.Errorf("tailscale: token response: %s", redact(err.Error(), s.client.Secret))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &APIError{Method: http.MethodPost, Path: "/api/v2/oauth/token", Status: resp.StatusCode,
			Message: redact(apiMessage(body), s.client.Secret),
			Body:    truncate(redact(string(body), s.client.Secret), maxErrorBody)}
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("tailscale: reading the token response: %s", redact(err.Error(), s.client.Secret))
	}
	if tok.AccessToken == "" {
		return "", errors.New("tailscale: token response has no access_token")
	}
	lifetime := time.Duration(tok.ExpiresIn) * time.Second
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	skew := tokenRefreshSkew
	if lifetime <= 2*skew {
		skew = lifetime / 4
	}
	s.token = tok.AccessToken
	s.refreshAt = s.now().Add(lifetime - skew)
	return tok.AccessToken, nil
}

func (s *tokenSource) Invalidate(token string) {
	s.mu.Lock()
	if s.token == token {
		s.token = ""
		s.refreshAt = time.Time{}
	}
	s.mu.Unlock()
}

func (s *tokenSource) secrets(token string) []string {
	return []string{s.client.Secret, token}
}

func apiMessage(body []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &m) == nil {
		return m.Message
	}
	return ""
}

func readBody(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response larger than %d bytes", limit)
	}
	return b, nil
}

type rawResponse struct {
	status int
	header http.Header
	body   []byte
}

// do sends one authenticated API request. On a 401 it invalidates the
// token and retries once. It never retries a 5xx, 429 or transport
// failure: creating a tailnet is not idempotent.
func do(ctx context.Context, baseURL string, hc *http.Client, auth *tokenSource, method, path string, body []byte, contentType, accept string, timeout time.Duration) (rawResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := auth.Token(ctx)
		if err != nil {
			return rawResponse{}, err
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, rd)
		if err != nil {
			return rawResponse{}, fmt.Errorf("tailscale: %s %s: %w", method, path, err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("User-Agent", userAgent)
		if accept != "" {
			req.Header.Set("Accept", accept)
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if body != nil {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("tailscale API %s %s: %s", method, path, redact(err.Error(), auth.secrets(tok)...))
			return rawResponse{}, lastErr
		}
		raw, rerr := readBody(resp.Body, maxResponseBody)
		_ = resp.Body.Close()
		if rerr != nil {
			return rawResponse{}, fmt.Errorf("tailscale API %s %s: %s", method, path, redact(rerr.Error(), auth.secrets(tok)...))
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			auth.Invalidate(tok)
			lastErr = &APIError{Method: method, Path: path, Status: resp.StatusCode,
				Message: redact(apiMessage(raw), auth.secrets(tok)...),
				Body:    truncate(redact(string(raw), auth.secrets(tok)...), maxErrorBody)}
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return rawResponse{status: resp.StatusCode, header: resp.Header, body: raw}, nil
		}
		return rawResponse{}, &APIError{Method: method, Path: path, Status: resp.StatusCode,
			Message: redact(apiMessage(raw), auth.secrets(tok)...),
			Body:    truncate(redact(string(raw), auth.secrets(tok)...), maxErrorBody)}
	}
	return rawResponse{}, lastErr
}

func ensureHTTPClient(hc *http.Client) *http.Client {
	if hc != nil {
		return hc
	}
	return &http.Client{}
}

func normalizeBaseURL(baseURL string) (string, error) {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("tailscale: base URL %q isn't an http(s) URL", baseURL)
	}
	return strings.TrimRight(baseURL, "/"), nil
}

// OrgAPI is an organization's OAuth client: it creates and lists API-only
// tailnets, and with the all scope deletes a tailnet through the token
// endpoint's tailnet parameter (cleanup).
type OrgAPI struct {
	baseURL string
	http    *http.Client
	org     OAuthClient
	auth    *tokenSource
	now     func() time.Time

	mu     sync.Mutex
	scoped map[string]*tokenSource
}

// NewOrgAPI makes an organization API client from the org-level OAuth
// client. hc nil means the default HTTP client; each request is bounded
// by a per-call timeout regardless.
func NewOrgAPI(baseURL string, hc *http.Client, org OAuthClient) (*OrgAPI, error) {
	if err := org.validate(); err != nil {
		return nil, fmt.Errorf("tailscale: organization OAuth client: %w", err)
	}
	base, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	hc = ensureHTTPClient(hc)
	a := &OrgAPI{baseURL: base, http: hc, org: org, now: time.Now, scoped: map[string]*tokenSource{}}
	a.auth = newTokenSource(base, hc, org, "", a.now)
	return a, nil
}

// BaseURL is the API base URL this client talks to.
func (a *OrgAPI) BaseURL() string { return a.baseURL }

// CreateTailnet creates an API-only tailnet named displayName. The
// response's one-time OAuth client is its credentials.
func (a *OrgAPI) CreateTailnet(ctx context.Context, displayName string) (Tailnet, error) {
	if strings.TrimSpace(displayName) == "" {
		return Tailnet{}, errors.New("tailscale: creating a tailnet needs a name")
	}
	body, _ := json.Marshal(map[string]string{"displayName": displayName})
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, "/api/v2/organizations/-/tailnets", body, "application/json", "application/json", requestTimeout)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusInternalServerError {
			return Tailnet{}, fmt.Errorf("tailscale: creating tailnet %q: the name already exists or the API couldn't create it (a name in use answers 500): %w", displayName, ae)
		}
		return Tailnet{}, fmt.Errorf("tailscale: creating tailnet %q: %w", displayName, err)
	}
	var t Tailnet
	if err := json.Unmarshal(raw.body, &t); err != nil {
		return Tailnet{}, fmt.Errorf("tailscale: reading the created tailnet: %w", err)
	}
	if t.ID == "" || t.OAuthClient == nil || t.OAuthClient.ID == "" || t.OAuthClient.Secret == "" {
		return Tailnet{}, errors.New("tailscale: created tailnet response is missing its ID or OAuth client")
	}
	return t, nil
}

// ListTailnets lists every tailnet in the organization.
func (a *OrgAPI) ListTailnets(ctx context.Context) ([]Tailnet, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodGet, "/api/v2/organizations/-/tailnets", nil, "", "application/json", requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("tailscale: listing tailnets: %w", err)
	}
	var resp struct {
		Tailnets []Tailnet `json:"tailnets"`
	}
	if err := json.Unmarshal(raw.body, &resp); err != nil {
		return nil, fmt.Errorf("tailscale: reading the tailnet list: %w", err)
	}
	if resp.Tailnets == nil {
		resp.Tailnets = []Tailnet{}
	}
	return resp.Tailnets, nil
}

func (a *OrgAPI) scopedFor(tailnetID string) *tokenSource {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.scoped[tailnetID]; ok {
		return s
	}
	s := newTokenSource(a.baseURL, a.http, a.org, tailnetID, a.now)
	a.scoped[tailnetID] = s
	return s
}

// DeleteTailnet deletes a tailnet with a token for it, obtained from the
// organization's all-scope client through the token endpoint's tailnet
// parameter. The engine deletes with the tailnet's own client instead.
func (a *OrgAPI) DeleteTailnet(ctx context.Context, tailnetID string) error {
	src := a.scopedFor(tailnetID)
	if _, err := do(ctx, a.baseURL, a.http, src, http.MethodDelete, "/api/v2/tailnet/"+url.PathEscape(tailnetID), nil, "", "application/json", deleteTimeout); err != nil {
		return fmt.Errorf("tailscale: deleting tailnet %s: %w", tailnetID, err)
	}
	return nil
}

// TailnetClient returns a client scoped to tailnetID using its own OAuth
// client (returned once at creation for a throwaway tailnet).
func (a *OrgAPI) TailnetClient(creds OAuthClient, tailnetID string) (*TailnetAPI, error) {
	if err := creds.validate(); err != nil {
		return nil, fmt.Errorf("tailscale: tailnet OAuth client: %w", err)
	}
	if tailnetID == "" {
		return nil, errors.New("tailscale: a tailnet client needs a tailnet ID")
	}
	auth := newTokenSource(a.baseURL, a.http, creds, "", a.now)
	return &TailnetAPI{baseURL: a.baseURL, http: a.http, tailnetID: tailnetID, auth: auth}, nil
}

// TailnetAPI talks to one tailnet with its own OAuth client.
type TailnetAPI struct {
	baseURL   string
	http      *http.Client
	tailnetID string
	auth      *tokenSource
}

func (a *TailnetAPI) tailnetPath(parts ...string) string {
	p := "/api/v2/tailnet/" + url.PathEscape(a.tailnetID)
	for _, part := range parts {
		p += "/" + url.PathEscape(part)
	}
	return p
}

// GetPolicy returns the tailnet's raw HuJSON policy.
func (a *TailnetAPI) GetPolicy(ctx context.Context) ([]byte, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodGet, a.tailnetPath("acl"), nil, "", "application/hujson", requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("tailscale: getting the policy: %w", err)
	}
	return raw.body, nil
}

// SetPolicy sets the tailnet's policy to raw HuJSON, without an ETag
// condition (the engine sets its own bootstrap and tofu's import takes
// over). Do not log pol: it is public, but the request carries the token.
func (a *TailnetAPI) SetPolicy(ctx context.Context, pol []byte) error {
	if _, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, a.tailnetPath("acl"), pol, "application/hujson", "application/json", requestTimeout); err != nil {
		return fmt.Errorf("tailscale: setting the policy: %w", err)
	}
	return nil
}

// Validation is Tailscale's answer to /acl/validate. Only Valid=true, a
// 200 with no failure message, lets an empty-grants run proceed (0021).
type Validation struct {
	Valid   bool
	Status  int
	Message string
	Body    string
}

// String names the response for a refusal, without secrets.
func (v Validation) String() string {
	switch {
	case v.Message != "":
		return fmt.Sprintf("status %d: %s", v.Status, v.Message)
	case v.Body != "":
		return fmt.Sprintf("status %d: %s", v.Status, v.Body)
	default:
		return fmt.Sprintf("status %d", v.Status)
	}
}

// ValidatePolicy asks Tailscale to validate pol (a HuJSON policy copy)
// and returns its answer. A non-2xx answer is returned as an invalid
// Validation; a transport error or timeout is an error.
func (a *TailnetAPI) ValidatePolicy(ctx context.Context, pol []byte) (Validation, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, a.tailnetPath("acl", "validate"), pol, "application/hujson", "application/json", requestTimeout)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			return Validation{Valid: false, Status: ae.Status, Message: ae.Message, Body: ae.Body}, nil
		}
		return Validation{}, err
	}
	v := Validation{Status: raw.status, Body: truncate(redact(string(raw.body), a.auth.client.Secret), maxErrorBody)}
	trimmed := bytes.TrimSpace(raw.body)
	if len(trimmed) == 0 {
		v.Valid = true
		return v, nil
	}
	var resp struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		v.Message = "unrecognized response: " + truncate(redact(string(trimmed), a.auth.client.Secret), 512)
		return v, nil
	}
	v.Message = redact(resp.Message, a.auth.client.Secret)
	// The API returns 200 with an empty body when valid; a 200 JSON body
	// with no message is valid to the official client too.
	v.Valid = resp.Message == ""
	return v, nil
}

// AuthKeyRequest creates one tagged, ephemeral, pre-authorized,
// single-use auth key.
type AuthKeyRequest struct {
	Tags        []string
	Expiry      time.Duration // default 15 minutes
	Description string
}

// CreateAuthKey creates an auth key and returns its secret. The key is
// for stdin only and never appears in an error or log.
func (a *TailnetAPI) CreateAuthKey(ctx context.Context, req AuthKeyRequest) (string, error) {
	if len(req.Tags) == 0 {
		return "", errors.New("tailscale: an auth key needs at least one tag in an API-only tailnet")
	}
	expiry := req.Expiry
	if expiry == 0 {
		expiry = 15 * time.Minute
	}
	type createCaps struct {
		Reusable      bool     `json:"reusable"`
		Ephemeral     bool     `json:"ephemeral"`
		Tags          []string `json:"tags"`
		Preauthorized bool     `json:"preauthorized"`
	}
	body, err := json.Marshal(map[string]any{
		"capabilities": map[string]any{
			"devices": map[string]any{"create": createCaps{
				Reusable: false, Ephemeral: true, Tags: req.Tags, Preauthorized: true,
			}},
		},
		"expirySeconds": int64(expiry / time.Second),
		"description":   req.Description,
	})
	if err != nil {
		return "", err
	}
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, a.tailnetPath("keys"), body, "application/json", "application/json", requestTimeout)
	if err != nil {
		return "", fmt.Errorf("tailscale: creating an auth key: %w", err)
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw.body, &key); err != nil {
		return "", fmt.Errorf("tailscale: reading the auth key: %w", err)
	}
	if key.Key == "" {
		return "", errors.New("tailscale: auth key response has no key")
	}
	return key.Key, nil
}

// Device is one device as the API lists it.
type Device struct {
	ID          string   `json:"id"`
	NodeID      string   `json:"nodeId"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Addresses   []string `json:"addresses"`
	Tags        []string `json:"tags"`
	Authorized  bool     `json:"authorized"`
	IsEphemeral bool     `json:"isEphemeral"`
	IsExternal  bool     `json:"isExternal"`
	User        string   `json:"user"`
	Created     string   `json:"created"`
}

// ListDevices lists every device in the tailnet.
func (a *TailnetAPI) ListDevices(ctx context.Context) ([]Device, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodGet, a.tailnetPath("devices"), nil, "", "application/json", requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("tailscale: listing devices: %w", err)
	}
	var resp struct {
		Devices []Device `json:"devices"`
	}
	if err := json.Unmarshal(raw.body, &resp); err != nil {
		return nil, fmt.Errorf("tailscale: reading the device list: %w", err)
	}
	if resp.Devices == nil {
		resp.Devices = []Device{}
	}
	return resp.Devices, nil
}

// SetDeviceIPv4 pins a device's Tailscale IPv4 address.
func (a *TailnetAPI) SetDeviceIPv4(ctx context.Context, deviceID, ipv4 string) error {
	body, _ := json.Marshal(map[string]string{"ipv4": ipv4})
	if _, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, "/api/v2/device/"+url.PathEscape(deviceID)+"/ip", body, "application/json", "application/json", requestTimeout); err != nil {
		return fmt.Errorf("tailscale: pinning device %s's IPv4 %s: %w", deviceID, ipv4, err)
	}
	return nil
}

// SetDeviceTags replaces a device's tags. The engine's keys carry them
// and tofu sets them; this is for checks and repairs.
func (a *TailnetAPI) SetDeviceTags(ctx context.Context, deviceID string, tags []string) error {
	if tags == nil {
		tags = []string{}
	}
	body, _ := json.Marshal(map[string][]string{"tags": tags})
	if _, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodPost, "/api/v2/device/"+url.PathEscape(deviceID)+"/tags", body, "application/json", "application/json", requestTimeout); err != nil {
		return fmt.Errorf("tailscale: setting device %s's tags: %w", deviceID, err)
	}
	return nil
}

// DeleteTailnet deletes the tailnet with its own OAuth client. A 404
// means it's already gone; callers may treat IsNotFound as success.
func (a *TailnetAPI) DeleteTailnet(ctx context.Context) error {
	if _, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodDelete, "/api/v2/tailnet/"+url.PathEscape(a.tailnetID), nil, "", "application/json", deleteTimeout); err != nil {
		return fmt.Errorf("tailscale: deleting tailnet %s: %w", a.tailnetID, err)
	}
	return nil
}

// User is one user as the API lists it.
type User struct {
	ID          string `json:"id"`
	LoginName   string `json:"loginName"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role,omitempty"`
}

// ListUsers lists the tailnet's users. API-only throwaway tailnets have no
// human users, but the endpoint is recorded for #36's import fixture.
func (a *TailnetAPI) ListUsers(ctx context.Context) ([]User, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodGet, a.tailnetPath("users"), nil, "", "application/json", requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("tailscale: listing users: %w", err)
	}
	var resp struct {
		Users []User `json:"users"`
	}
	if err := json.Unmarshal(raw.body, &resp); err != nil {
		return nil, fmt.Errorf("tailscale: reading the user list: %w", err)
	}
	if resp.Users == nil {
		resp.Users = []User{}
	}
	return resp.Users, nil
}

// GetSettings returns the tailnet's settings object for the synthetic
// recording fixture. The fixture recorder sanitizes every value before
// writing; raw settings never reach an artifact.
func (a *TailnetAPI) GetSettings(ctx context.Context) (map[string]any, error) {
	raw, err := do(ctx, a.baseURL, a.http, a.auth, http.MethodGet, a.tailnetPath("settings"), nil, "", "application/json", requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("tailscale: reading settings: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw.body, &out); err != nil {
		return nil, fmt.Errorf("tailscale: reading the settings response: %w", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}
