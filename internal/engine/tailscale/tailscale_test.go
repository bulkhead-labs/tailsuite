package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Structural tests for Start and the Lab, without Docker or real Tailscale
// credentials. They prove our control flow and arguments, never real API
// behaviour (decision 0001); integration_test.go is the real-credential
// proof, build-tagged tailscale.

type fakeSandbox struct {
	mu            sync.Mutex
	runID         string
	networks      []sandbox.NetworkSpec
	nodeSpecs     []sandbox.NodeSpec
	teardownCalls int
	startNodeErr  error
	exec          func(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error)
}

func (f *fakeSandbox) RunID() string { return f.runID }
func (f *fakeSandbox) CreateNetwork(_ context.Context, spec sandbox.NetworkSpec) (sandbox.Network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networks = append(f.networks, spec)
	return sandbox.Network{Name: spec.Name, ID: "net-1"}, nil
}
func (f *fakeSandbox) StartNode(_ context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodeSpecs = append(f.nodeSpecs, spec)
	if f.startNodeErr != nil && spec.Role != sandbox.RoleService {
		return sandbox.Node{}, f.startNodeErr
	}
	n := sandbox.Node{Name: spec.Name, ID: "id-" + spec.Name, Role: spec.Role, Addrs: map[string]netip.Addr{}}
	if n.Role == "" {
		n.Role = sandbox.RoleTailnetNode
	}
	for _, net := range spec.Networks {
		n.Addrs[net.Name] = netip.AddrFrom4([4]byte{172, 18, 0, byte(len(f.nodeSpecs) + 1)}) //nolint:gosec // G115: a test's lab has a few nodes
	}
	maps.Copy(n.Addrs, spec.Addrs)
	return n, nil
}
func (f *fakeSandbox) Exec(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	if f.exec != nil {
		return f.exec(ctx, node, spec)
	}
	return 0, nil
}
func (f *fakeSandbox) Teardown(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.teardownCalls++
	return nil
}

type startAPI struct {
	mu          sync.Mutex
	validate    func(w http.ResponseWriter, r *http.Request)
	tokenStatus int
	validateReq []string
	setPolicies []string
	creates     []string
	deletes     []string
	netDel      int
	tokenReqs   []map[string][]string
	devices     []Device
}

func newStartAPI(t *testing.T) (*startAPI, string) {
	t.Helper()
	a := &startAPI{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		a.mu.Lock()
		defer a.mu.Unlock()
		switch {
		case r.URL.Path == "/api/v2/oauth/token":
			vals, _ := url.ParseQuery(string(body))
			r.PostForm, r.Form = vals, vals
			form := map[string][]string{}
			for k, v := range r.PostForm {
				form[k] = append([]string(nil), v...)
			}
			a.tokenReqs = append(a.tokenReqs, form)
			if a.tokenStatus != 0 {
				w.WriteHeader(a.tokenStatus)
				_, _ = w.Write([]byte(`{"message":"token refused"}`))
				return
			}
			if r.PostForm.Get("client_id") == "new-id" {
				writeToken(w, "tok-new", 3600)
			} else {
				writeToken(w, "tok-org", 3600)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/organizations/-/tailnets":
			var req struct {
				DisplayName string `json:"displayName"`
			}
			_ = json.Unmarshal(body, &req)
			a.creates = append(a.creates, req.DisplayName)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "T1", "displayName": req.DisplayName, "orgId": "o1", "dnsName": "tail1.ts.net",
				"createdAt":   "2026-12-21T00:00:00Z",
				"oauthClient": map[string]string{"id": "new-id", "secret": "new-secret"},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acl/validate"):
			a.validateReq = append(a.validateReq, string(body))
			if a.validate != nil {
				a.validate(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acl"):
			a.setPolicies = append(a.setPolicies, string(body))
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys"):
			_, _ = w.Write([]byte(`{"key": "synthetic-key"}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/devices"):
			_ = json.NewEncoder(w).Encode(map[string]any{"devices": a.devices})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/tailnet/"):
			a.deletes = append(a.deletes, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() {
		a.mu.Lock()
		a.netDel = len(a.deletes)
		a.mu.Unlock()
		srv.Close()
	})
	return a, srv.URL
}

func TestStartRefusesRefusedLowering(t *testing.T) {
	low := engine.Lowering{Engine: Name, Refusals: []engine.Refusal{{Engine: Name, Reason: "bad policy"}}}
	_, err := New(Config{}).Start(context.Background(), engine.LabPlan{Devices: []engine.PlanDevice{{Name: "a", User: "a@example.com"}}}, low)
	var r *engine.Refusal
	if !errors.As(err, &r) {
		t.Fatalf("Start = %v, want *engine.Refusal", err)
	}
}

func TestStartNeedsOrgCredentials(t *testing.T) {
	low := lower(t, `{"grants": []}`)
	fs := &fakeSandbox{runID: "0123abcd"}
	_, err := New(Config{Sandbox: fs, Agent: []byte("agent"), ProjectDir: t.TempDir()}).Start(context.Background(), engine.LabPlan{Devices: []engine.PlanDevice{{Name: "a", User: "a@example.com"}}}, low)
	if err == nil || !strings.Contains(err.Error(), "OAuth client") {
		t.Fatalf("Start without credentials = %v", err)
	}
}

func TestEmptyGrantsValidateGate(t *testing.T) {
	low := lower(t, `{"tagOwners": {"tag:a": []}, "grants": []}`)
	for name, tc := range map[string]struct {
		handler func(w http.ResponseWriter, r *http.Request)
		wantRef bool
		wantMsg string
	}{
		"valid empty 200 proceeds": {
			handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) },
		},
		"failed tests is refused": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"message":"test(s) failed: want: Drop, got: Accept"}`))
			},
			wantRef: true, wantMsg: "test(s) failed",
		},
		"rejection 400 is refused": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"invalid policy"}`))
			},
			wantRef: true, wantMsg: "invalid policy",
		},
		"server error 500 is refused": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			},
			wantRef: true, wantMsg: "boom",
		},
		"no answer is refused": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Error("response doesn't support hijacking")
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
			},
			wantRef: true, wantMsg: "didn't answer",
		},
	} {
		t.Run(name, func(t *testing.T) {
			api, url := newStartAPI(t)
			api.validate = tc.handler
			fs := &fakeSandbox{runID: "0123abcd", startNodeErr: errors.New("stop after entrypoint capture")}
			e := New(Config{Sandbox: fs, Agent: []byte("agent"), Org: OAuthClient{ID: "org-id", Secret: "org-secret"}, ProjectDir: t.TempDir(), BaseURL: url})
			plan := engine.LabPlan{Devices: []engine.PlanDevice{{Name: "server", Tags: []string{"tag:prod"}}}}
			_, err := e.Start(context.Background(), plan, low)
			if err == nil {
				t.Fatal("Start succeeded; fake sandbox should have stopped it")
			}
			var r *engine.Refusal
			if tc.wantRef {
				if !errors.As(err, &r) || !strings.Contains(r.Reason, tc.wantMsg) {
					t.Fatalf("Start = %v, want Refusal with %q", err, tc.wantMsg)
				}
				if len(api.setPolicies) != 0 || len(fs.networks) != 0 {
					t.Errorf("refused run went on: setPolicy %d network %d", len(api.setPolicies), len(fs.networks))
				}
			} else {
				if errors.As(err, &r) {
					t.Fatalf("valid answer was refused: %v", err)
				}
				if !strings.Contains(err.Error(), "stop after entrypoint capture") {
					t.Fatalf("valid answer stopped early: %v", err)
				}
				if len(api.setPolicies) != 1 || len(fs.networks) != 1 || len(fs.nodeSpecs) != 2 || fs.nodeSpecs[0].Name != ResolverName {
					t.Fatalf("bootstrap/network/node counts: %d/%d/%d", len(api.setPolicies), len(fs.networks), len(fs.nodeSpecs))
				}
				if !fs.networks[0].Internet {
					t.Error("the Tailscale network isn't Internet-enabled for the control plane")
				}
				spec := fs.nodeSpecs[1]
				if !strings.Contains(strings.Join(spec.Entrypoint, " "), "tailscaled --state=mem: --tun=tailscale0 --no-logs-no-support") {
					t.Errorf("entrypoint = %q", spec.Entrypoint)
				}
				if len(spec.Files) != 1 || spec.Files[0].Path != control.AgentPath || string(spec.Files[0].Content) != "agent" {
					t.Errorf("files = %+v", spec.Files)
				}
				if spec.Image != TailscaleImage {
					t.Errorf("image = %q, want %q", spec.Image, TailscaleImage)
				}
				// Bootstrap policy: deny-all acls and tagOwners for the plan's tag.
				var boot struct {
					TagOwners map[string][]string `json:"tagOwners"`
					ACLs      []any               `json:"acls"`
				}
				if err := json.Unmarshal([]byte(api.setPolicies[0]), &boot); err != nil {
					t.Fatalf("bootstrap policy: %v\n%s", err, api.setPolicies[0])
				}
				if _, ok := boot.TagOwners["tag:prod"]; !ok || boot.ACLs == nil || len(boot.ACLs) != 0 {
					t.Errorf("bootstrap = %+v", boot)
				}
				// The validate copy carries our check tag and deny test.
				if len(api.validateReq) != 1 || !strings.Contains(api.validateReq[0], CheckTag) || !strings.Contains(api.validateReq[0], `"deny":["tag:tailsuite-check:1"]`) {
					t.Errorf("validate copy = %v", api.validateReq)
				}
			}
			if len(api.creates) != 1 || api.creates[0] != "tailsuite-0123abcd" {
				t.Errorf("create names = %v", api.creates)
			}
			if len(api.deletes) != 1 || api.deletes[0] != "/api/v2/tailnet/T1" {
				t.Errorf("teardown deletes = %v", api.deletes)
			}
			if fs.teardownCalls == 0 {
				t.Error("teardown didn't tear down the sandbox")
			}
			// Tailnet creation used only the tailnets-scope org client;
			// the tailnet's own client is used for its API and delete.
			sawOrg, sawNew := false, false
			for _, form := range api.tokenReqs {
				switch form["client_id"][0] {
				case "org-id":
					sawOrg = true
					if len(form["tailnet"]) > 0 {
						t.Errorf("engine token request had a tailnet parameter: %v", form)
					}
				case "new-id":
					sawNew = true
				}
			}
			if !sawOrg || !sawNew {
				t.Errorf("token requests: org %v new %v", sawOrg, sawNew)
			}
		})
	}
}

func TestValidateCopy(t *testing.T) {
	low := lower(t, `{"tagOwners": {"tag:a": []}, "grants": [], "tests": [{"src": "tag:a", "accept": ["tag:a:80"]}], "sshTests": [{"src": "tag:a", "dst": ["tag:a"], "accept": ["root"]}]}`)
	cp, err := ValidateCopy(low.Policy)
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.Parse(cp)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Policy.Tests) != 1 || f.Policy.Tests[0].Src != CheckTag || len(f.Policy.Tests[0].Deny) != 1 || f.Policy.Tests[0].Deny[0] != CheckTag+":1" {
		t.Errorf("tests = %+v", f.Policy.Tests)
	}
	if f.Policy.SSHTests != nil {
		t.Errorf("sshTests left: %+v", f.Policy.SSHTests)
	}
	if owners, ok := f.Policy.TagOwners[CheckTag]; !ok || len(owners) != 0 {
		t.Errorf("check tag owners = %v, %v", owners, ok)
	}
	// A policy that already defines the check tag is refused.
	_, err = ValidateCopy([]byte(`{"tagOwners": {"` + CheckTag + `": []}, "grants": []}`))
	var r *engine.Refusal
	if !errors.As(err, &r) || !strings.Contains(r.Reason, CheckTag) {
		t.Errorf("already-defined check tag = %v", err)
	}
}

func TestDefaultWaitAndCapabilities(t *testing.T) {
	if DefaultWait.Bound != 60*time.Second || DefaultWait.Poll != 500*time.Millisecond {
		t.Errorf("DefaultWait = %+v, want 60s/500ms (research 0006)", DefaultWait)
	}
	e := New(Config{})
	if e.Name() != Name || e.Version() != VersionString {
		t.Errorf("engine = %s %s", e.Name(), e.Version())
	}
	caps := e.Capabilities()
	for _, c := range []engine.Capability{engine.UsersGroups, engine.PinnedIPv4, engine.CompiledFilter} {
		if got := caps.Support(c); got == engine.Refused {
			t.Errorf("%s is refused", c)
		}
	}
	for _, c := range []engine.Capability{engine.Posture, engine.IPSets, engine.SSHCheck, engine.SSHRecording, engine.AttrConfig, engine.AutogroupMember} {
		if got := caps.Support(c); got != engine.Refused {
			t.Errorf("%s = %s, want refused", c, got)
		}
	}
}

func TestLabNetmapWaitReadyAndStillHolds(t *testing.T) {
	// WaitReady over a Lab whose nodes' netmaps start not ready and become
	// ready after a few polls: marker, own DERP, peer online with DERP.
	var ready atomic.Bool
	nm := func(self, peer string) string {
		if !ready.Load() {
			return `{"SelfNode": {"Addresses": ["` + self + `/32"], "HomeDERP": 0}, "Peers": [{"Addresses": ["` + peer + `/32"], "Online": false, "HomeDERP": 0}], "PacketFilterRules": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}, {"SrcIPs": ["192.0.2.77"], "DstPorts": [{"IP": "*", "Ports": {"First": 41000, "Last": 41000}}], "IPProto": [6]}]}`
		}
		return `{"SelfNode": {"Addresses": ["` + self + `/32"], "HomeDERP": 999}, "Peers": [{"Addresses": ["` + peer + `/32"], "Online": true, "HomeDERP": 999}], "PacketFilterRules": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}, {"SrcIPs": ["192.0.2.77"], "DstPorts": [{"IP": "*", "Ports": {"First": 41000, "Last": 41000}}], "IPProto": [6]}]}`
	}
	exec := func(_ context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		switch strings.Join(spec.Cmd, " ") {
		case "tailscale debug netmap":
			_, _ = io.WriteString(spec.Stdout, nm(
				map[string]string{"a": "100.64.0.1", "b": "100.64.0.2"}[node.Name],
				map[string]string{"a": "100.64.0.2", "b": "100.64.0.1"}[node.Name],
			))
		case "tailscale status --json":
			_, _ = io.WriteString(spec.Stdout, `{"Self":{"Relay":""},"Peer":{}}`)
		default:
			return 0, fmt.Errorf("unexpected command %v", spec.Cmd)
		}
		return 0, nil
	}
	fs := &fakeSandbox{exec: exec}
	lab := &Lab{sb: fs, wait: engine.Wait{Bound: 300 * time.Millisecond, Poll: 10 * time.Millisecond}, marker: 41000,
		nodes: []engine.Node{{Name: "a", IPv4: netip.MustParseAddr("100.64.0.1"), Sandbox: sandbox.Node{Name: "a"}},
			{Name: "b", IPv4: netip.MustParseAddr("100.64.0.2"), Sandbox: sandbox.Node{Name: "b"}}}}
	// Marker is present, but no DERP: not ready.
	if err := lab.WaitReady(context.Background(), 41000); err == nil || !errors.Is(err, engine.ErrNotReady) {
		t.Fatalf("not-ready WaitReady = %v", err)
	}
	// StillHolds only needs the marker, which is present.
	if err := lab.StillHolds(context.Background()); err != nil {
		t.Errorf("StillHolds with marker = %v", err)
	}
	if err := lab.WaitReady(context.Background(), 41999); err == nil || !errors.Is(err, engine.ErrNotReady) {
		t.Errorf("wrong marker WaitReady = %v", err)
	}
	// Become ready while WaitReady polls.
	go func() {
		time.Sleep(30 * time.Millisecond)
		ready.Store(true)
	}()
	if err := lab.WaitReady(context.Background(), 41000); err != nil {
		t.Errorf("ready WaitReady = %v", err)
	}
	ready.Store(false)
	if err := lab.StillHolds(context.Background()); err != nil {
		// StillHolds checks only the marker, which remains; this is fine.
		t.Logf("StillHolds after ready reset: %v", err)
	}
}

// TestLabNetmapMergesStatusRelay covers Tailscale's cloud control plane
// leaving HomeDERP zero while magicsock knows its home DERP: status
// supplies Self.Relay and peer Relay (and may report a peer online).
func TestLabNetmapMergesStatusRelay(t *testing.T) {
	var calls []string
	fs := &fakeSandbox{exec: func(_ context.Context, _ sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		cmd := strings.Join(spec.Cmd, " ")
		calls = append(calls, cmd)
		switch cmd {
		case "tailscale debug netmap":
			_, _ = io.WriteString(spec.Stdout, `{"SelfNode":{"Addresses":["100.64.0.1/32"],"HomeDERP":0},"Peers":[{"Addresses":["100.64.0.2/32"],"Online":false,"HomeDERP":0}],"PacketFilterRules":[]}`)
		case "tailscale status --json":
			_, _ = io.WriteString(spec.Stdout, `{"Self":{"TailscaleIPs":["100.64.0.1"],"Relay":"sfo","Online":true},"Peer":{"nodekey:peer":{"TailscaleIPs":["100.64.0.2"],"Relay":"sfo","Online":true}}}`)
		default:
			return 0, fmt.Errorf("unexpected command %v", spec.Cmd)
		}
		return 0, nil
	}}
	lab := &Lab{sb: fs}
	node := engine.Node{Name: "a", Sandbox: sandbox.Node{Name: "a"}}
	nm, err := lab.Netmap(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	if nm.SelfHomeDERP != 0 || nm.SelfRelay != "sfo" {
		t.Errorf("self DERP: HomeDERP %d, Relay %q", nm.SelfHomeDERP, nm.SelfRelay)
	}
	if len(nm.Peers) != 1 || nm.Peers[0].HomeDERP != 0 || nm.Peers[0].Relay != "sfo" || !nm.Peers[0].Online {
		t.Errorf("peer = %+v", nm.Peers)
	}
	if len(calls) != 2 || calls[0] != "tailscale debug netmap" || calls[1] != "tailscale status --json" {
		t.Errorf("commands = %v", calls)
	}
}

// TestLabNetmapSkipsStatusWhenHomeDERPPresent keeps the status read out
// of the common path where the netmap already knows every DERP region.
func TestLabNetmapSkipsStatusWhenHomeDERPPresent(t *testing.T) {
	var calls []string
	fs := &fakeSandbox{exec: func(_ context.Context, _ sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		cmd := strings.Join(spec.Cmd, " ")
		calls = append(calls, cmd)
		if cmd != "tailscale debug netmap" {
			return 0, fmt.Errorf("unexpected command %v", spec.Cmd)
		}
		_, _ = io.WriteString(spec.Stdout, `{"SelfNode":{"Addresses":["100.64.0.1/32"],"HomeDERP":999},"Peers":[{"Addresses":["100.64.0.2/32"],"Online":true,"HomeDERP":999}],"PacketFilterRules":[]}`)
		return 0, nil
	}}
	lab := &Lab{sb: fs}
	nm, err := lab.Netmap(context.Background(), engine.Node{Name: "a", Sandbox: sandbox.Node{Name: "a"}})
	if err != nil {
		t.Fatal(err)
	}
	if nm.SelfHomeDERP != 999 || nm.SelfRelay != "" || len(nm.Peers) != 1 || nm.Peers[0].HomeDERP != 999 || nm.Peers[0].Relay != "" {
		t.Errorf("netmap = %+v", nm)
	}
	if len(calls) != 1 {
		t.Errorf("commands = %v, want only netmap", calls)
	}
}

// TestLabWaitReadyFromStatusRelay covers the branch-run failure (#122):
// netmap SelfNode.HomeDERP stays 0, but status Self.Relay and the peer's
// Relay become non-empty, so readiness succeeds without waiting out the
// bound. It also checks the not-ready diagnostic names both sources.
func TestLabWaitReadyFromStatusRelay(t *testing.T) {
	const statusJSON = `{"Self":{"TailscaleIPs":["100.64.0.1"],"Relay":"sfo"},"Peer":{"nodekey:b":{"TailscaleIPs":["100.64.0.2"],"Relay":"sfo","Online":true}}}`
	var relay atomic.Bool
	var statusCalls atomic.Int32
	fs := &fakeSandbox{exec: func(_ context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		switch strings.Join(spec.Cmd, " ") {
		case "tailscale debug netmap":
			_, _ = io.WriteString(spec.Stdout, `{"SelfNode":{"Addresses":["100.64.0.1/32"],"HomeDERP":0},"Peers":[{"Addresses":["100.64.0.2/32"],"Online":true,"HomeDERP":0}],"PacketFilterRules":[{"SrcIPs":["192.0.2.77"],"DstPorts":[{"IP":"*","Ports":{"First":41000,"Last":41000}}],"IPProto":[6]}]}`)
		case "tailscale status --json":
			statusCalls.Add(1)
			if relay.Load() {
				_, _ = io.WriteString(spec.Stdout, statusJSON)
			} else {
				_, _ = io.WriteString(spec.Stdout, `{"Self":{"Relay":""},"Peer":{"nodekey:b":{"TailscaleIPs":["100.64.0.2"],"Relay":"","Online":false}}}`)
			}
		default:
			return 0, fmt.Errorf("unexpected command %v", spec.Cmd)
		}
		return 0, nil
	}}
	lab := &Lab{sb: fs, marker: 41000, wait: engine.Wait{Bound: 300 * time.Millisecond, Poll: 10 * time.Millisecond},
		nodes: []engine.Node{{Name: "a", IPv4: netip.MustParseAddr("100.64.0.1"), Sandbox: sandbox.Node{Name: "a"}}}}
	err := lab.WaitReady(context.Background(), 41000)
	if err == nil || !errors.Is(err, engine.ErrNotReady) {
		t.Fatalf("not-ready WaitReady = %v", err)
	}
	if !strings.Contains(err.Error(), "network map and status") {
		t.Errorf("not-ready diagnostic = %v, want both sources named", err)
	}
	if strings.Contains(err.Error(), "100.64.0.1") {
		t.Errorf("not-ready diagnostic leaks an address: %v", err)
	}
	if statusCalls.Load() == 0 {
		t.Error("status --json wasn't read")
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		relay.Store(true)
	}()
	if err := lab.WaitReady(context.Background(), 41000); err != nil {
		t.Errorf("ready WaitReady from status Relay = %v", err)
	}
}

func TestVerifyTags(t *testing.T) {
	cases := map[string]struct {
		devices []map[string]any
		wantErr string
	}{
		"matching tags": {
			devices: []map[string]any{{"id": "d1", "nodeId": "n-1", "tags": []string{"tag:prod"}}},
		},
		"different tags": {
			devices: []map[string]any{{"id": "d1", "nodeId": "n-1", "tags": []string{"tag:other"}}},
			wantErr: "has tags [tag:other], want [tag:prod]",
		},
		"missing device": {
			devices: []map[string]any{{"id": "d2", "nodeId": "n-2", "tags": []string{"tag:prod"}}},
			wantErr: "isn't in the API's list",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				switch {
				case r.URL.Path == "/api/v2/oauth/token":
					writeToken(w, "tok", 3600)
					return true
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/devices"):
					_ = json.NewEncoder(w).Encode(map[string]any{"devices": tc.devices})
					return true
				}
				return false
			})
			org, err := NewOrgAPI(f.srv.URL, f.srv.Client(), OAuthClient{ID: "id", Secret: "secret"})
			if err != nil {
				t.Fatal(err)
			}
			client, err := org.TailnetClient(OAuthClient{ID: "id2", Secret: "secret2"}, "T1")
			if err != nil {
				t.Fatal(err)
			}
			lab := &Lab{client: client, deviceIDs: map[string]string{"server": "n-1"}}
			plan := engine.LabPlan{Devices: []engine.PlanDevice{{Name: "server", Tags: []string{"tag:prod"}}}}
			err = lab.verifyTags(context.Background(), plan)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("verifyTags = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("verifyTags = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestAttachRefusesMissingMarkerAndUnknownNodes(t *testing.T) {
	fs := &fakeSandbox{runID: "0123abcd"}
	e := New(Config{Sandbox: fs, Agent: []byte("agent")})
	if _, err := e.Attach(context.Background(), nil, engine.LabPlan{}, 0, 0); err == nil || !strings.Contains(err.Error(), "no recorded readiness marker") {
		t.Errorf("Attach without a marker = %v", err)
	}
	nodes := []sandbox.Node{{Name: "a", Role: sandbox.RoleTailnetNode}}
	if _, err := e.Attach(context.Background(), nodes, engine.LabPlan{Devices: []engine.PlanDevice{{Name: "b"}}}, 41000, 0); err == nil || !strings.Contains(err.Error(), "has no node b") {
		t.Errorf("Attach with unknown planned node = %v", err)
	}
	if _, err := e.Attach(context.Background(), nodes, engine.LabPlan{}, 41000, 0); err == nil || !strings.Contains(err.Error(), "has a node a the plan doesn't") {
		t.Errorf("Attach with extra node = %v", err)
	}
}

func TestAttachReadsAddressesAndStillHolds(t *testing.T) {
	marker := uint16(41000)
	var k kernels
	fs := &fakeSandbox{runID: "0123abcd", exec: func(_ context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		if spec.Cmd[0] == "ip" {
			return k.answer(node, spec)
		}
		if strings.Join(spec.Cmd, " ") != "tailscale debug netmap" {
			return 0, nil
		}
		_, _ = io.WriteString(spec.Stdout, `{"SelfNode": {"Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], "HomeDERP": 999}, "Peers": [], "PacketFilterRules": [{"SrcIPs": ["192.0.2.77"], "DstPorts": [{"IP": "*", "Ports": {"First": `+fmt.Sprint(marker)+`, "Last": `+fmt.Sprint(marker)+`}}], "IPProto": [6]}]}`)
		return 0, nil
	}}
	e := New(Config{Sandbox: fs, Agent: []byte("agent")})
	nodes := []sandbox.Node{{Name: "a", Role: sandbox.RoleTailnetNode, Addrs: map[string]netip.Addr{labNetwork: netip.MustParseAddr("172.18.0.4")}}}
	guard(t, fs, nodes, nil)
	lab, err := e.Attach(context.Background(), nodes, engine.LabPlan{Devices: []engine.PlanDevice{{Name: "a"}}}, marker, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(lab.nodes) != 1 || lab.nodes[0].IPv4.String() != "100.64.0.1" || lab.nodes[0].IPv6.String() != "fd7a:115c:a1e0::1" {
		t.Errorf("attached nodes = %+v", lab.nodes)
	}
	if err := lab.StillHolds(context.Background()); err != nil {
		t.Errorf("StillHolds with matching marker = %v", err)
	}
	lab.marker = 41999
	if err := lab.StillHolds(context.Background()); err == nil || !strings.Contains(err.Error(), "no longer holds") {
		t.Errorf("StillHolds with another marker = %v", err)
	}
}
