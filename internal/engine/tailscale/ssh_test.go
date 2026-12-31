package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

func TestSSHServerFlags(t *testing.T) {
	const up = "tailscale up --auth-key=file:/dev/stdin --hostname=db --accept-dns=false --accept-routes=false --timeout=1m30s"
	const daemon = control.AgentPath + " run --node db -- tailscaled --state=mem: --tun=tailscale0 --no-logs-no-support"
	for _, c := range []struct {
		ssh        bool
		up, daemon string
	}{
		{false, up, daemon},
		{true, up + " --ssh", daemon + " --statedir=/var/lib/tailscale"},
	} {
		d := engine.PlanDevice{Name: "db", Tags: []string{"tag:db"}, SSH: c.ssh}
		if got := strings.Join(joinArgs(d, false), " "); got != c.up {
			t.Errorf("SSH %t: joins with\n%s\nwant\n%s", c.ssh, got, c.up)
		}
		if got := strings.Join(tailscaledEntrypoint(d), " "); got != c.daemon {
			t.Errorf("SSH %t: runs\n%s\nwant\n%s", c.ssh, got, c.daemon)
		}
	}
}

var sshDevices = []engine.PlanDevice{
	{Name: "laptop", User: "alice@example.com"},
	{Name: "server", Tags: []string{"tag:web", "tag:prod"}, SSH: true},
	{Name: "desk", User: "alice@example.com", SSH: true},
	{Name: "vault", Tags: []string{"tag:vault"}, SSH: true}, // no policy here defines its tag
}

// markedLab is nodes that show the markers of the policy in a file, as if Tailscale
// had just sent it to them. It's about what the engine asks for and checks, and
// never evidence of what Tailscale does (0001).
type markedLab struct {
	fakeSandbox
	kernels
	file string

	mu    sync.Mutex
	ups   map[string]string // each node's `tailscale up`
	reads map[string]int    // of each node's netmap, since the file was there
	// late is how many of those reads show no SSH marker yet, on every node.
	late int
	// instead is the SSH policy that a node shows instead, by the node's name.
	instead map[string]string
	// unguards is a node that loses a line of its guard as it joins.
	unguards string
}

func newMarkedLab(t *testing.T) *markedLab {
	m := &markedLab{file: filepath.Join(t.TempDir(), "applied.hujson"), ups: map[string]string{}, reads: map[string]int{}}
	m.runID, m.exec = "0123abcd", m.answers
	return m
}

func (m *markedLab) answers(ctx context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	if spec.Cmd[0] == control.AgentPath {
		return 0, agent.New(n.Name).Serve(ctx, spec.Stdin, spec.Stdout)
	}
	if spec.Cmd[0] == "ip" {
		return m.answer(n, spec)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch cmd := strings.Join(spec.Cmd, " "); {
	case strings.HasPrefix(cmd, "tailscale up "):
		if got := m.guarded(); got != len(sshDevices) {
			return -1, fmt.Errorf("%s joins, and %d of the %d devices have the guard", n.Name, got, len(sshDevices))
		}
		m.ups[n.Name] = cmd
		if n.Name == m.unguards {
			m.lose(n.Name)
		}
	case strings.HasPrefix(cmd, "cat /sys/class/net/"):
	case cmd == "tailscale debug prefs":
		_, _ = fmt.Fprintf(spec.Stdout, `{"RunSSH": %t}`, n.Name != "laptop")
	case cmd == "tailscale debug netmap":
		filter, ssh := "", ""
		b, err := os.ReadFile(m.file)
		if err == nil {
			m.reads[n.Name]++
			f, err := policy.Parse(b)
			if err != nil {
				return -1, err
			}
			for _, g := range f.Policy.Grants {
				if port, ok := strings.CutPrefix(g.IP[0], "tcp:"); ok && g.Src[0] == engine.MarkerSource {
					filter = fmt.Sprintf(`{"SrcIPs": ["192.0.2.77"], "IPProto": [6], "DstPorts": [{"IP": "*", "Ports": {"First": %[1]s, "Last": %[1]s}}]}`, port)
				}
			}
			for _, r := range f.Policy.SSH {
				if as := r.Users[0]; strings.HasPrefix(as, login.MarkerPrefix) && m.reads[n.Name] > m.late {
					ssh = fmt.Sprintf(`{"principals": [{"nodeIP": "100.64.0.1"}], "sshUsers": {"root": "", %[1]q: %[1]q}, "action": {"accept": true}}`, as)
				}
			}
		}
		ssh = `{"rules": [` + ssh + `]}`
		if other, ok := m.instead[n.Name]; ok {
			ssh = other
		}
		i := slices.IndexFunc(sshDevices, func(d engine.PlanDevice) bool { return d.Name == n.Name })
		_, _ = fmt.Fprintf(spec.Stdout, `{"SelfNode": {"Addresses": ["100.64.0.%d/32"], "HomeDERP": 999}, "PacketFilterRules": [%s], "SSHPolicy": %s}`, i+1, filter, ssh)
	default:
		return -1, fmt.Errorf("not scripted: %s", cmd)
	}
	return 0, nil
}

// apply gives the nodes a policy with the two markers, which may be of two applies.
func (m *markedLab) apply(t *testing.T, filter, ssh uint16) {
	t.Helper()
	pol, _, err := engine.WithMarker([]byte(`{"tagOwners": {"tag:prod": []}, "grants": []}`), filter)
	if err == nil {
		pol, _, err = engine.WithSSHMarker(pol, ssh, []string{"tag:prod"})
	}
	if err := errors.Join(err, os.WriteFile(m.file, pol, 0o600)); err != nil {
		t.Fatal(err)
	}
}

func (m *markedLab) attach(t *testing.T, marker uint16) *Lab {
	t.Helper()
	var nodes []sandbox.Node
	for _, d := range sshDevices {
		nodes = append(nodes, sandbox.Node{Name: d.Name, Role: sandbox.RoleTailnetNode, Addrs: map[string]netip.Addr{labNetwork: netip.MustParseAddr("172.18.0.4")}})
	}
	guard(t, m, nodes, nil)
	l, err := New(Config{Sandbox: m, Wait: engine.Wait{Bound: 50 * time.Millisecond, Poll: 5 * time.Millisecond}}).Attach(t.Context(), nodes, engine.LabPlan{Devices: sshDevices}, marker, 0)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// start starts a lab as a run does, but for the API, the nodes and OpenTofu.
func (m *markedLab) start(t *testing.T, src string) (*Lab, error) {
	t.Helper()
	api, url := newStartAPI(t)
	for i, d := range sshDevices {
		api.devices = append(api.devices, Device{NodeID: "n-" + d.Name, Addresses: []string{fmt.Sprintf("100.64.0.%d", i+1)}, Tags: tagsFor(d)})
	}
	script := filepath.Join(t.TempDir(), "tofu")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncp ../policy.hujson '"+m.file+"'\n"), 0o700); err != nil { //nolint:gosec // G306: it has to run
		t.Fatal(err)
	}
	e := New(Config{Sandbox: m, Agent: []byte("agent"), Org: OAuthClient{ID: "org-id", Secret: "org-secret"}, BaseURL: url, Tofu: script,
		ProjectDir: writeProjectWith(t, "devices = {}\n", src), Wait: engine.Wait{Bound: 10 * time.Second, Poll: time.Millisecond}})
	l, err := e.Start(t.Context(), engine.LabPlan{Devices: sshDevices}, lower(t, src))
	if err != nil {
		return nil, err
	}
	return l.(*Lab), nil
}

// The policy OpenTofu is given has both markers, and the lab isn't up before each
// server shows both.
func TestStartMarksItsSSHServers(t *testing.T) {
	m := newMarkedLab(t)
	m.late = 3
	const src = `{
		"tagOwners": {"tag:prod": [], "tag:web": []},
		"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"]}],
		"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}],
	}`
	l, err := m.start(t, src)
	if err != nil {
		t.Fatal(err)
	}

	applied, err := os.ReadFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	want, err := withMarkers(lower(t, src).Policy, l.Marker(), sshDevices, 0, nil)
	if err != nil || !bytes.Equal(applied, want) {
		t.Errorf("%v; OpenTofu applied\n%s\nwant\n%s", err, applied, want)
	}
	f, err := policy.Parse(applied)
	if err != nil {
		t.Fatal(err)
	}
	var marked []string
	for _, r := range f.Policy.SSH[1:] {
		if !slices.Equal(r.Src, r.Dst) || !slices.Equal(r.Users, []string{engine.SSHMarkerLogin(l.Marker())}) || r.Action != "accept" {
			t.Errorf("the marker's rule is %+v", r)
		}
		marked = append(marked, r.Src...)
	}
	// desk is alice's, and she's a tag here. server's first tag will do.
	if want := []string{"tag:prod", TagForUser("alice@example.com"), "tag:vault"}; !slices.Equal(marked, want) {
		t.Errorf("marked for %v, want %v", marked, want)
	}
	if _, defined := f.Policy.TagOwners["tag:vault"]; !defined {
		t.Errorf("a rule names tag:vault, and tagOwners is %v", f.Policy.TagOwners)
	}

	for i, d := range sshDevices {
		if n := l.Nodes()[i]; n.SSH != d.SSH || n.Name != d.Name {
			t.Errorf("node %d is %+v, want %+v", i, n, d)
		}
		if got, want := m.ups[d.Name], strings.Join(joinArgs(d, false), " "); got != want {
			t.Errorf("%s joined with %q, want %q", d.Name, got, want)
		}
		if got, want := m.nodeSpecs[i+1].Entrypoint, tailscaledEntrypoint(d); !slices.Equal(got, want) {
			t.Errorf("%s runs %q, want %q", d.Name, got, want)
		}
		// It's read again until it shows its marker.
		if d.SSH && m.reads[d.Name] <= m.late {
			t.Errorf("%s's netmap was read %d times, and the first %d had no SSH marker", d.Name, m.reads[d.Name], m.late)
		}
		if s, err := l.SSHServer(t.Context(), l.Nodes()[i]); err != nil || s.On != d.SSH || !s.Current {
			t.Errorf("%s's SSH server: %+v, %v", d.Name, s, err)
		}
	}
	if err := errors.Join(l.StillHolds(t.Context()), l.Teardown(t.Context())); err != nil {
		t.Error(err)
	}
}

// A policy for a lab with no SSH server gets the filter's marker alone.
func TestNoServerNoSSHMarker(t *testing.T) {
	const pol = `{"tagOwners": {"tag:prod": []}, "grants": []}`
	got, err := withMarkers([]byte(pol), 41000, sshDevices[:1], 0, nil)
	want, _, werr := engine.WithMarker([]byte(pol), 41000)
	if err := errors.Join(err, werr); err != nil || !bytes.Equal(got, want) {
		t.Errorf("%v: %s, want %s", err, got, want)
	}
}

// A lab that another process reopens still knows which devices run an SSH server,
// and waits for each.
func TestAttachKnowsItsSSHServers(t *testing.T) {
	m := newMarkedLab(t)
	m.apply(t, 41000, 41000)
	l := m.attach(t, 41000)
	for i, n := range l.Nodes() {
		if n.SSH != sshDevices[i].SSH {
			t.Errorf("%s runs an SSH server: %t", n.Name, n.SSH)
		}
		if s, err := l.SSHServer(t.Context(), n); err != nil || s.On != n.SSH || !s.Current {
			t.Errorf("%s: %+v, %v", n.Name, s, err)
		}
	}
	// A device that runs no server needs no SSH policy. One that does, does.
	m.instead = map[string]string{"laptop": "null"}
	if err := l.WaitReady(t.Context(), 41000); err != nil {
		t.Errorf("laptop has no SSH policy, and runs no server: %v", err)
	}
	m.instead = map[string]string{"desk": "null"}
	err := l.WaitReady(t.Context(), 41000)
	if want := "node desk: its SSH policy doesn't hold the marker yet (waited 50ms)"; !errors.Is(err, engine.ErrNotReady) || !strings.Contains(err.Error(), want) {
		t.Errorf("desk has no SSH policy: %v, want %q", err, want)
	}
}

func TestStillHoldsNeedsBothMarkers(t *testing.T) {
	const port, other = 41000, 41001
	m := newMarkedLab(t)
	l := m.attach(t, port)
	for name, c := range map[string]struct {
		filter, ssh uint16
		instead     map[string]string
		holds       bool
	}{
		"both":                      {port, port, nil, true},
		"another filter":            {other, port, nil, false},
		"another SSH policy":        {port, other, nil, false},
		"another policy":            {other, other, nil, false},
		"no SSH policy on a server": {port, port, map[string]string{"server": "null"}, false},
		"one that can't be read":    {port, port, map[string]string{"server": `{"rules": 1}`}, false},
		"none on laptop, no server": {port, port, map[string]string{"laptop": "null"}, true},
	} {
		m.apply(t, c.filter, c.ssh)
		m.instead = c.instead
		if err := l.StillHolds(t.Context()); (err == nil) != c.holds {
			t.Errorf("%s: %v, want it to hold: %t", name, err, c.holds)
		} else if strings.Contains(name, "read") && strings.Contains(err.Error(), "another process") {
			t.Errorf("%s: %v, and no other process did that", name, err)
		}
	}
}

// writeProjectWith writes a project folder with these values for its tofu/ and this
// policy.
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

// sshPolicyIn says whether what `tailscale debug netmap` printed has an SSH policy.
// The engine reads none and an empty one alike.
func sshPolicyIn(netmap []byte) string {
	var nm struct {
		SSHPolicy *struct{ Rules *[]json.RawMessage }
	}
	switch err := json.Unmarshal(netmap, &nm); {
	case err != nil:
		return "one that can't be read"
	case nm.SSHPolicy == nil:
		return "none"
	case nm.SSHPolicy.Rules == nil:
		return "one with no list of rules"
	default:
		return fmt.Sprintf("one with %d rules", len(*nm.SSHPolicy.Rules))
	}
}

// nodesHold is what every server's SSH policy says as it was compiled, which shows how
// its rules name their sources, and whether each other node is sent one. What can't be
// read is a problem, and nothing is said of what it holds.
func nodesHold(ctx context.Context, sb sandbox.Sandbox, lab engine.Lab) (held, problems []string) {
	for _, n := range lab.Nodes() {
		if n.SSH {
			line, ok := sshlogins.Held(ctx, lab, n)
			if !ok {
				problems = append(problems, line)
				continue
			}
			held = append(held, line)
			continue
		}
		var out bytes.Buffer
		if code, err := sb.Exec(ctx, n.Sandbox, sandbox.ExecSpec{Cmd: []string{"tailscale", "debug", "netmap"}, Stdout: &out}); err != nil || code != 0 {
			problems = append(problems, sshlogins.Clean(fmt.Sprintf("%s's netmap: exit %d, %v", n.Name, code, err), lab.Nodes()))
			continue
		}
		held = append(held, fmt.Sprintf("%s runs no SSH server, and its SSH policy is: %s", n.Name, sshPolicyIn(out.Bytes())))
	}
	return held, problems
}

// A node that couldn't be read is a problem, and isn't described as one that holds
// nothing.
func TestNodesHold(t *testing.T) {
	m := newMarkedLab(t)
	m.apply(t, 41000, 41000)
	l := m.attach(t, 41000)
	held, problems := nodesHold(t.Context(), m, l)
	if len(held) != len(sshDevices) || len(problems) != 0 {
		t.Fatalf("held %q, problems %q", held, problems)
	}
	answer := m.exec
	m.exec = func(ctx context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
		if n.Name == "laptop" || n.Name == "server" {
			return 1, errors.New("no answer from 100.64.0.1")
		}
		return answer(ctx, n, spec)
	}
	rest, problems := nodesHold(t.Context(), m, l)
	if len(rest) != len(sshDevices)-2 || len(problems) != 2 {
		t.Errorf("held %q, problems %q", rest, problems)
	}
	for _, line := range rest {
		if !slices.Contains(held, line) {
			t.Errorf("another node's line became %q", line)
		}
	}
	if all := strings.Join(problems, "\n"); strings.Contains(all, "100.64.") || strings.Contains(all, "0 rules") || !strings.Contains(all, "no answer from laptop") {
		t.Errorf("the problems are %q", problems)
	}
}

func TestSSHPolicyIn(t *testing.T) {
	for netmap, want := range map[string]string{
		`{}`:                                   "none",
		`{"SSHPolicy": null}`:                  "none",
		`{"SSHPolicy": {}}`:                    "one with no list of rules",
		`{"SSHPolicy": {"rules": null}}`:       "one with no list of rules",
		`{"SSHPolicy": {"rules": []}}`:         "one with 0 rules",
		`{"SSHPolicy": {"rules": [{}, {}]}}`:   "one with 2 rules",
		`{"SSHPolicy": {"rules": {"a": "b"}}}`: "one that can't be read",
	} {
		if got := sshPolicyIn([]byte(netmap)); got != want {
			t.Errorf("%s: %s, want %s", netmap, got, want)
		}
	}
}
