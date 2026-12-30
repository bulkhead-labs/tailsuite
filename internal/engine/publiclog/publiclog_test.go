package publiclog

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	for text, want := range map[string]string{ //nolint:gosec // G101: every value is made up
		`status 400: src "tag:a" isn't valid`:                                      `status 400: src "tag:a" isn't valid`,
		"dial tcp 100.64.0.1:22: i/o timeout":                                      "dial tcp (a tailnet address):22: i/o timeout",
		"100.127.255.254 and 100.63.0.1, 100.128.0.1, 192.0.2.10":                  "(a tailnet address) and 100.63.0.1, 100.128.0.1, 192.0.2.10",
		"dial tcp [fd7a:115c:a1e0::9a37:cd4d]:22, FD7A:115C:A1E0:0:0::1/128":       "dial tcp [(a tailnet address)]:22, (a tailnet address)/128",
		"tailscale API POST /api/v2/tailnet/T1234CNTRL/acl: status 400":            "tailscale API POST /api/v2/tailnet/(hidden)/acl: status 400",
		`Post "https://api.tailscale.com/api/v2/tailnet/odd-id/acl": EOF`:          `Post "https://api.tailscale.com/(hidden)": EOF`,
		"node laptop's device n292kg92CNTRL has no tags":                           "node laptop's device (hidden) has no tags",
		"laptop.tail1234.ts.net is offline":                                        "laptop.(hidden).ts.net is offline",
		"To authenticate, visit:\n\n\thttps://login.tailscale.com/a/0123abcd\n":    "To authenticate, visit:\n\n\thttps://login.tailscale.com/(hidden)\n",
		"open http://127.0.0.1:8080/#token, or ssh://root:word@100.64.0.1?a=b now": "open http://127.0.0.1:8080/(hidden) or ssh://(a tailnet address)?(hidden) now",
		"key tskey-auth-k123CNTRL-SECRET, and https://api.tailscale.com":           "key tskey-(hidden), and https://api.tailscale.com",
	} {
		if got := Clean(text); got != want {
			t.Errorf("%q\ngave %q\nwant %q", text, got, want)
		}
	}
}

func TestALineIsCleanedWhole(t *testing.T) {
	c := &cleaner{}
	c.hide("odd-tailnet", "odd-tailnet-secret", "short")
	r, w := io.Pipe()
	go func() {
		for _, part := range []string{"in odd-tai", "lnet, with odd-tailnet-secret, is a short", " line\n", "100.64.", "0.1"} {
			_, _ = io.WriteString(w, part)
		}
		_ = w.Close()
	}()
	var out strings.Builder
	c.copy(&out, r)
	if want := "in (hidden), with (hidden), is a short line\n(a tailnet address)"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The transport learns from an answer, and hands it on as it came.
func TestLearning(t *testing.T) {
	const created = `{"id": "odd-tailnet", "displayName": "tailsuite-1", "dnsName": "odd-name.example.com", "oauthClient": {"id": "odd-client", "secret": "odd-secret"}, "devices": [{"nodeId": "odd-node"}, 1]}`
	broken := errors.New("connection reset")
	for name, c := range map[string]struct {
		path string
		body io.Reader
		err  error
		want string
	}{
		"an answer":         {"/api/v2/organizations/-/tailnets", strings.NewReader(created), nil, "(hidden) tailsuite-1 (hidden) (hidden) (hidden) (hidden)"},
		"half an answer":    {"/api/v2/x", io.MultiReader(strings.NewReader(created), failing{broken}), broken, "(hidden) tailsuite-1 (hidden) (hidden) (hidden) (hidden)"},
		"another server's":  {"/x", strings.NewReader(created), nil, "odd-tailnet tailsuite-1 odd-name.example.com odd-client odd-secret odd-node"},
		"not JSON at all":   {"/api/v2/x", strings.NewReader("<html>"), nil, "odd-tailnet tailsuite-1 odd-name.example.com odd-client odd-secret odd-node"},
		"no answer, though": {"/api/v2/x", nil, broken, "odd-tailnet tailsuite-1 odd-name.example.com odd-client odd-secret odd-node"},
	} {
		t.Run(name, func(t *testing.T) {
			cl := &cleaner{}
			l := learning{roundTrip(func(*http.Request) (*http.Response, error) {
				if c.body == nil {
					return nil, c.err
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(c.body)}, nil
			}), cl}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.example.com"+c.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := l.RoundTrip(req)
			if c.body == nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("got %v", err)
				}
			} else {
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if !errors.Is(err, c.err) || name != "not JSON at all" && string(body) != created {
					t.Errorf("the answer became %q, %v", body, err)
				}
			}
			if got := cl.clean("odd-tailnet tailsuite-1 odd-name.example.com odd-client odd-secret odd-node"); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
