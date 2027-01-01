package tailscale

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/jointest"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// inProcess answers requests without a network, which fake time can't wait on.
type inProcess http.HandlerFunc

func (h inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func TestJoinWithASlowSession(t *testing.T) {
	jointest.Slow(t, func(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) error {
		hc := &http.Client{Transport: inProcess(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/keys") {
				_, _ = w.Write([]byte(`{"key": "` + jointest.Key + `"}`))
				return
			}
			writeToken(w, "tok", 3600)
		})}
		org, err := NewOrgAPI("", hc, OAuthClient{ID: "org-id", Secret: "org-secret"})
		if err != nil {
			return err
		}
		client, err := org.TailnetClient(OAuthClient{ID: "new-id", Secret: "new-secret"}, "T1")
		if err != nil {
			return err
		}
		l := &Lab{sb: sb, client: client, nodes: []engine.Node{{Name: node.Name, Sandbox: node}}}
		return l.join(ctx, 0, engine.PlanDevice{Name: node.Name, Tags: []string{"tag:db"}}, false)
	})
}
