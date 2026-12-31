package tailscale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine/portforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/publiclog"
)

// How TestPortForms talks to the API, here without the tailscale tag so that
// every pull request tests it.

// attemptBound is the most one request may take of what the caller allows.
const attemptBound = 15 * time.Second

// said is an error for a log that anybody can read. Of an API error that's the status
// and the message, which is the API's own text and is cleaned too, and never the path,
// which has the tailnet's ID, or the body.
func said(err error) string {
	text := err.Error()
	var walk func(error)
	walk = func(err error) {
		if ae, ok := err.(*APIError); ok { //nolint:errorlint // it walks the tree itself, to find each one
			short := fmt.Sprintf("status %d: %s", ae.Status, ae.Message)
			if ae.Message == "" {
				short = fmt.Sprintf("status %d, with no message", ae.Status)
			}
			text = strings.ReplaceAll(text, ae.Error(), short)
		}
		switch err := err.(type) { //nolint:errorlint // as above
		case interface{ Unwrap() error }:
			if next := err.Unwrap(); next != nil {
				walk(next)
			}
		case interface{ Unwrap() []error }:
			for _, next := range err.Unwrap() {
				walk(next)
			}
		}
	}
	walk(err)
	return publiclog.Clean(text)
}

// ask asks Tailscale whether it takes a policy.
func ask(client *TailnetAPI) portforms.Ask {
	return func(ctx context.Context, pol []byte) (string, error) {
		var v Validation
		err := patiently(ctx, func(ctx context.Context) (int, error) {
			var err error
			v, err = client.ValidatePolicy(ctx, pol)
			if err != nil || v.Valid {
				return v.Status, err
			}
			// Only these are about the policy. Any other status, such as a
			// refused token's, and a body that can't be read, are no answer.
			if about := v.Status == http.StatusOK || v.Status == http.StatusBadRequest; !about || strings.HasPrefix(v.Message, "unrecognized response") {
				err = errors.New(v.String())
			}
			return v.Status, err
		})
		if err != nil || v.Valid {
			return "", err
		}
		return v.String(), nil
	}
}

// save sets the tailnet's policy.
func save(client *TailnetAPI) func(ctx context.Context, pol []byte) error {
	return func(ctx context.Context, pol []byte) error {
		return patiently(ctx, func(ctx context.Context) (int, error) {
			err := client.SetPolicy(ctx, pol)
			var ae *APIError
			if errors.As(err, &ae) {
				return ae.Status, err
			}
			return 0, err
		})
	}
}

// patiently makes an API request again, a few times, while the API is busy or
// can't be reached (status 0).
func patiently(ctx context.Context, do func(ctx context.Context) (status int, err error)) error {
	for wait := time.Second; ; wait *= 2 {
		actx, cancel := context.WithTimeout(ctx, attemptBound)
		status, err := do(actx)
		cancel()
		again := status == 0 || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
		if err == nil || !again || wait > 8*time.Second {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// answering is a client whose policy requests get these answers in turn, the
// last one from then on: a status and a body, "drop" or "hang".
func answering(t *testing.T, answers ...string) (*TailnetAPI, *int) {
	t.Helper()
	asked := new(int)
	return deciding(t, func([]byte) string {
		*asked++
		return answers[min(*asked, len(answers))-1]
	}), asked
}

// deciding is a client whose policy requests get the answer that decide gives for
// their policy, as answering writes one.
func deciding(t *testing.T, decide func(pol []byte) string) *TailnetAPI {
	t.Helper()
	return serving(t, func(_ string, pol []byte) string { return decide(pol) })
}

// serving is one whose answers depend on the request's path too.
func serving(t *testing.T, decide func(path string, pol []byte) string) *TailnetAPI {
	t.Helper()
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/oauth/token") {
			return reply(http.StatusOK, `{"access_token": "synthetic", "expires_in": 3600}`)
		}
		pol, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		a := decide(r.URL.Path, pol)
		switch a {
		case "drop":
			return nil, errors.New("connection reset")
		case "hang":
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		status, body, _ := strings.Cut(a, " ")
		code, err := strconv.Atoi(status)
		if err != nil {
			return nil, err
		}
		return reply(code, body)
	})}
	org, err := NewOrgAPI(DefaultBaseURL, hc, OAuthClient{ID: "synthetic", Secret: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := org.TailnetClient(OAuthClient{ID: "synthetic", Secret: "synthetic"}, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAskTellsARejectionFromNoAnswer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answers  []string
		rejected string // part of it, or empty
		noAnswer bool
	}{
		{name: "taken", answers: []string{"200 "}},
		{name: "taken, with a body", answers: []string{"200 {}"}},
		{name: "rejected", answers: []string{`200 {"message": "bad port"}`}, rejected: "bad port"},
		{name: "rejected by status", answers: []string{`400 {"message": "bad port"}`}, rejected: "bad port"},
		{name: "busy, then rejected", answers: []string{"429 ", "503 ", `400 {"message": "bad port"}`}, rejected: "bad port"},
		{name: "dropped, then taken", answers: []string{"drop", "200 "}},
		{name: "hung, then taken", answers: []string{"hang", "200 "}},
		{name: "always busy", answers: []string{"429 "}, noAnswer: true},
		{name: "always hung", answers: []string{"hang"}, noAnswer: true},
		{name: "a refused token", answers: []string{`401 {"message": "not allowed"}`}, noAnswer: true},
		{name: "a body that isn't JSON", answers: []string{"200 <html>"}, noAnswer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, _ := answering(t, tc.answers...)
				start := time.Now()
				rejected, err := ask(client)(t.Context(), []byte("{}"))
				if (err != nil) != tc.noAnswer || (rejected != "") != (tc.rejected != "") || !strings.Contains(rejected, tc.rejected) {
					t.Errorf("rejected %q, %v", rejected, err)
				}
				if took := time.Since(start); took > 2*time.Minute {
					t.Errorf("took %s", took)
				}
			})
		})
	}
}

func TestSaveTriesAgainOnlyWhenItMayHelp(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []string
		asked   int
		fails   bool
	}{
		{name: "saved", answers: []string{"200 {}"}, asked: 1},
		{name: "busy, dropped, then saved", answers: []string{"503 ", "drop", "200 {}"}, asked: 3},
		{name: "rejected", answers: []string{`400 {"message": "bad port"}`}, asked: 1, fails: true},
		{name: "always busy", answers: []string{"503 "}, asked: 5, fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, asked := answering(t, tc.answers...)
				if err := save(client)(t.Context(), []byte("{}")); (err != nil) != tc.fails || *asked != tc.asked {
					t.Errorf("%d requests, %v; want %d", *asked, err, tc.asked)
				}
			})
		})
	}
}

func TestSaid(t *testing.T) {
	refused := &APIError{Method: "POST", Path: "/api/v2/tailnet/odd-id/acl", Status: 400, Message: "no such tag in T1234CNTRL", Body: `{"message": "no such tag in T1234CNTRL", "more": "SECRET"}`}
	busy := &APIError{Method: "DELETE", Path: "/api/v2/tailnet/odd-id", Status: 503, Body: "<html>SECRET</html>"}
	for want, err := range map[string]error{
		"tailscale: setting the policy: status 400: no such tag in (hidden)": fmt.Errorf("tailscale: setting the policy: %w", refused),
		"one: status 400: no such tag in (hidden)\ntwo: three: status 503, with no message\ndial tcp (a tailnet address):22: refused": errors.Join(
			fmt.Errorf("one: %w", refused), fmt.Errorf("two: %w", fmt.Errorf("three: %w", busy)), errors.New("dial tcp 100.64.0.1:22: refused")),
	} {
		if got := said(err); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}
