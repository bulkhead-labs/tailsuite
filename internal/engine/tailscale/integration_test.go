//go:build tailscale

package tailscale

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/cleanup"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// Real-credential integration tests for the Tailscale engine. They create
// and delete real API-only tailnets in the dedicated test organization,
// run real tailscaled nodes in Docker and apply the policy with OpenTofu.
// They're build-tagged `tailscale`, never run in the per-PR gate, and skip
// when the test organization's credentials aren't in the environment:
//
//	TAILSCALE_OAUTH_CLIENT_ID=... TAILSCALE_OAUTH_CLIENT_SECRET=... \
//	  go test -tags tailscale ./internal/engine/tailscale/
//
// One cleanup test also needs the nightly-only cleanup client
// TS_CLEANUP_OAUTH_CLIENT_ID/TS_CLEANUP_OAUTH_CLIENT_SECRET.
//
// Every policy is synthetic.

func orgCreds(t *testing.T) OAuthClient {
	t.Helper()
	id, secret := os.Getenv("TAILSCALE_OAUTH_CLIENT_ID"), os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET")
	if id == "" || secret == "" {
		t.Skip("real Tailscale credentials not set (TAILSCALE_OAUTH_CLIENT_ID/SECRET); structural tests are the per-PR proof")
	}
	return OAuthClient{ID: id, Secret: secret}
}

func buildAgent(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "tailsuite-agent")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "github.com/bulkhead-labs/tailsuite/cmd/tailsuite-agent") //nolint:gosec,noctx // G204: this test's own temporary file; no deadline to honour
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, b)
	}
	agentBinary, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return agentBinary
}

func writeProject(t *testing.T) string {
	t.Helper()
	return writeProjectWith(t, "devices = {\n  server = { tags = [\"tag:prod\"] }\n  db     = { tags = [\"tag:db\"] }\n}\n", syntheticPolicy)
}

func writeProjectWith(t *testing.T, values, policy string) string {
	t.Helper()
	dir := t.TempDir()
	tofuDir := filepath.Join(dir, "tofu")
	if err := os.MkdirAll(tofuDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tofuDir, tofu.ModuleFile), tofu.Current().Module, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tofuDir, tofu.ValuesFile), []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.hujson"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const syntheticPolicy = `// Synthetic: the startup lab with a user lowered to a tag.
{
	"groups": {"group:eng": ["alice@example.com"]},
	"tagOwners": {"tag:prod": ["autogroup:admin"], "tag:db": ["autogroup:admin"]},
	"grants": [
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432", "udp:5432"]},
	],
}`

func testModel(t *testing.T) model.Tailnet {
	t.Helper()
	f, err := policy.Parse([]byte(syntheticPolicy))
	if err != nil {
		t.Fatal(err)
	}
	return model.Tailnet{
		Policy: f,
		Users:  []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}},
		Devices: []model.Device{
			{Name: "laptop", User: "alice@example.com"},
			{Name: "server", Tags: []string{"tag:prod"}},
			{Name: "db", Tags: []string{"tag:db"}},
		},
	}
}

func TestTailscaleEngineEndToEnd(t *testing.T) {
	creds := orgCreds(t)
	if _, err := exec.LookPath("tofu"); err != nil {
		t.Skip("OpenTofu (tofu) isn't in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sb.Close() }()
	agentBinary := buildAgent(t)
	projectDir := writeProject(t)
	model := testModel(t)
	low, err := Lower(model)
	if err != nil || low.Refused() {
		t.Fatalf("Lower: %v %v", err, low.Err())
	}
	plan := engine.LabPlan{Devices: []engine.PlanDevice{
		{Name: "laptop", User: "alice@example.com"},
		{Name: "server", Tags: []string{"tag:prod"}, IPv4: "100.100.99.2"},
		{Name: "db", Tags: []string{"tag:db"}},
	}}
	e := New(Config{Sandbox: sb, Agent: agentBinary, Org: creds, ProjectDir: projectDir, Tofu: "tofu"})
	lab, err := e.Start(ctx, plan, low)
	if err != nil {
		t.Fatal(err)
	}
	tl := lab.(*Lab)
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := tl.Teardown(tctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
	}()
	nodes := map[string]engine.Node{}
	for _, n := range lab.Nodes() {
		nodes[n.Name] = n
		if !n.IPv4.IsValid() || !n.IPv6.IsValid() {
			t.Errorf("%s addresses %v %v", n.Name, n.IPv4, n.IPv6)
		}
	}
	if nodes["server"].IPv4.String() != "100.100.99.2" {
		t.Errorf("server pinned IP = %s, want 100.100.99.2", nodes["server"].IPv4)
	}
	if tl.marker == 0 {
		t.Error("no readiness marker recorded")
	}
	// Listen and prove real traffic: allow, positive control, deny. Each port
	// is open over TCP and UDP alike, so only the policy tells them apart.
	session := func(name string) *control.Session {
		s, err := control.Start(ctx, sb, nodes[name].Sandbox)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	setListeners := func(name string, ports ...int) {
		var want []agent.Listener
		for _, p := range ports {
			want = append(want, agent.Listener{Proto: "tcp", Port: p}, agent.Listener{Proto: "udp", Port: p})
		}
		if _, _, err := session(name).SetListeners(ctx, want); err != nil {
			t.Fatal(err)
		}
	}
	probe := func(proto, from, to string, port int) agent.ProbeResult {
		r, err := session(from).Probe(ctx, agent.ProbeSpec{Proto: proto, Host: nodes[to].IPv4.String(), Port: port, Via: engine.TailnetInterface, Timeout: agent.Duration(3 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	setListeners("server", 80, 5432)
	setListeners("db", 5432)
	if r := probe("tcp", "laptop", "server", 80); r.Outcome != agent.Success || r.Peer != "server" {
		t.Errorf("laptop → server:80 = %+v", r)
	}
	if r := probe("tcp", "server", "db", 5432); r.Outcome != agent.Success || r.Peer != "db" {
		t.Errorf("server → db:5432 = %+v", r)
	}
	if r := probe("tcp", "laptop", "server", 5432); r.Outcome != agent.Timeout || r.Connected {
		t.Errorf("laptop → server:5432 (deny) = %+v", r)
	}
	// UDP and pings (0049). server:80 is open to laptop over TCP only, which
	// is enough for a ping, one way.
	if r := probe("udp", "server", "db", 5432); r.Outcome != agent.Success || r.Peer != "db" {
		t.Errorf("server → db:5432/udp = %+v", r)
	}
	if r := probe("udp", "laptop", "server", 80); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("laptop → server:80/udp (deny) = %+v, want silence after three", r)
	}
	if r := probe("udp", "server", "server", 80); r.Outcome != agent.Success || r.Peer != "server" {
		t.Errorf("positive control, server asks itself on 80/udp = %+v", r)
	}
	if r := probe("icmp", "laptop", "server", 0); r.Outcome != agent.Success {
		t.Errorf("laptop pings server = %+v, want an answer", r)
	}
	if r := probe("icmp", "server", "laptop", 0); r.Outcome != agent.Timeout || r.Sent != 3 {
		t.Errorf("server pings laptop (deny) = %+v, want silence after three", r)
	}
	// No rule joins laptop and db, so they aren't peers: nothing is sent,
	// though the lab's network does have a way out.
	for proto, port := range map[string]int{"tcp": 5432, "udp": 5432, "icmp": 0} {
		if r := probe(proto, "laptop", "db", port); r.Outcome != agent.Error || !r.NoRoute || r.Sent != 0 {
			t.Errorf("laptop → db over %s = %+v, want no route, and nothing sent", proto, r)
		}
	}
}

func TestCreateTailnetNameCollision500(t *testing.T) {
	creds := orgCreds(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	org, err := NewOrgAPI(DefaultBaseURL, nil, creds)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := sandbox.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	name := "tailsuite-" + runID
	first, err := org.CreateTailnet(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	own, err := org.TailnetClient(*first.OAuthClient, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := own.DeleteTailnet(tctx); err != nil && !IsNotFound(err) {
			t.Errorf("deleting first tailnet: %v", err)
		}
	}()
	if _, err := org.CreateTailnet(ctx, name); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("creating a duplicate name = %v, want the 500 already-exists error", err)
	}
}

func TestEmptyGrantsValidateRealAnswers(t *testing.T) {
	creds := orgCreds(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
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
		t.Fatal(err)
	}
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := client.DeleteTailnet(tctx); err != nil && !IsNotFound(err) {
			t.Errorf("deleting tailnet: %v", err)
		}
	}()
	// 0021: the check copy of {"grants": []} is valid; a bare policy with
	// neither section fails the deny test.
	valid, err := ValidateCopy([]byte(`{"tagOwners": {}, "grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	v, err := client.ValidatePolicy(ctx, valid)
	if err != nil || !v.Valid {
		t.Errorf("grants: [] validate = %+v, %v; want valid", v, err)
	}
	blank, err := ValidateCopy([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	v, err = client.ValidatePolicy(ctx, blank)
	if err != nil {
		t.Fatal(err)
	}
	if v.Valid {
		t.Errorf("no acls/grants validate = %+v, want invalid", v)
	}
}

type cleanupAPIAdapter struct{ org *OrgAPI }

func (a cleanupAPIAdapter) ListTailnets(ctx context.Context) ([]cleanup.Tailnet, error) {
	ts, err := a.org.ListTailnets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]cleanup.Tailnet, 0, len(ts))
	for _, tln := range ts {
		out = append(out, cleanup.Tailnet{ID: tln.ID, DisplayName: tln.DisplayName, CreatedAt: tln.CreatedAt})
	}
	return out, nil
}

func (a cleanupAPIAdapter) DeleteTailnet(ctx context.Context, id string) error {
	return a.org.DeleteTailnet(ctx, id)
}

func TestCleanupDeletesCreatedTailnet(t *testing.T) {
	creds := orgCreds(t)
	cid, csecret := os.Getenv(cleanup.EnvClientID), os.Getenv(cleanup.EnvClientSecret)
	if cid == "" || csecret == "" {
		t.Skip("nightly cleanup credentials not set (TS_CLEANUP_OAUTH_CLIENT_ID/SECRET)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	org, err := NewOrgAPI(DefaultBaseURL, nil, creds)
	if err != nil {
		t.Fatal(err)
	}
	cleanupOrg, err := NewOrgAPI(DefaultBaseURL, nil, OAuthClient{ID: cid, Secret: csecret})
	if err != nil {
		t.Fatal(err)
	}
	// Protect every tailnet that already exists (including the original,
	// whatever its name) and only ever delete the one this test creates.
	before, err := cleanupOrg.ListTailnets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	protectedIDs, protectedNames := map[string]bool{}, map[string]bool{}
	for _, tln := range before {
		protectedIDs[tln.ID] = true
		protectedNames[tln.DisplayName] = true
	}
	runID, err := sandbox.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	name := "tailsuite-" + runID
	tn, err := org.CreateTailnet(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	own, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := own.DeleteTailnet(tctx); err != nil && !IsNotFound(err) {
			t.Logf("fallback delete of %s (may already be deleted by cleanup): %v", tn.ID, err)
		}
	}()
	time.Sleep(2 * time.Second) // the API's createdAt has second precision
	res, err := (&cleanup.Cleaner{
		API:            cleanupAPIAdapter{org: cleanupOrg},
		MinAge:         time.Nanosecond,
		ProtectedIDs:   protectedIDs,
		ProtectedNames: protectedNames,
	}).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted+res.AlreadyGone != 1 || len(res.Errors) != 0 {
		t.Errorf("cleanup result = %+v, want the created tailnet deleted and nothing else", res)
	}
}
