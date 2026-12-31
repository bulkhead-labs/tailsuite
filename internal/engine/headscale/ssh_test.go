package headscale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func TestSSHServerFlags(t *testing.T) {
	const up = "tailscale up --login-server=https://tailsuite-headscale --auth-key=file:/dev/stdin --hostname=db --accept-dns=false --accept-routes=false --timeout=1m0s"
	const daemon = control.AgentPath + " run --node db -- tailscaled --state=mem: --tun=tailscale0 --no-logs-no-support"
	for _, c := range []struct {
		ssh        bool
		up, daemon string
	}{
		{false, up, daemon},
		{true, up + " --ssh", daemon + " --statedir=/var/lib/tailscale"},
	} {
		d := engine.PlanDevice{Name: "db", Tags: []string{"tag:db"}, SSH: c.ssh}
		if got := strings.Join(joinArgs(d, false, false), " "); got != c.up {
			t.Errorf("SSH %t: joins with\n%s\nwant\n%s", c.ssh, got, c.up)
		}
		if got := strings.Join(entrypoint(d), " "); got != c.daemon {
			t.Errorf("SSH %t: runs\n%s\nwant\n%s", c.ssh, got, c.daemon)
		}
	}
}

// markedLab is a control plane and nodes that show the markers of whatever policy
// was last set. It's about what the engine asks for and checks, and never
// evidence of what headscale does: TestSSH has the real one.
type markedLab struct {
	sandbox.Sandbox // what it doesn't script isn't called
	set             string
	filter          uint16
	ssh             []string // the marker logins of its ssh rules
	// instead is the SSH policy that a node shows instead, by the node's name.
	instead map[string]string
}

func (*markedLab) RunID() string { return "0a1b2c3d" }

func (m *markedLab) Exec(_ context.Context, n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	switch cmd := strings.Join(spec.Cmd, " "); cmd {
	case "headscale health":
	case "headscale policy set -f /dev/stdin":
		b, err := io.ReadAll(spec.Stdin)
		if err != nil {
			return -1, err
		}
		f, err := policy.Parse(b)
		if err != nil {
			return -1, err
		}
		m.set, m.filter, m.ssh = string(b), 0, nil
		for _, g := range f.Policy.Grants {
			if g.Src[0] == engine.MarkerSource {
				if _, err := fmt.Sscanf(g.IP[0], "tcp:%d", &m.filter); err != nil {
					return -1, err
				}
			}
		}
		for _, r := range f.Policy.SSH {
			if strings.HasPrefix(r.Users[0], login.MarkerPrefix) {
				m.ssh = append(m.ssh, r.Users[0])
			}
		}
	case "tailscale debug netmap":
		var rules []string
		for _, as := range m.ssh {
			rules = append(rules, fmt.Sprintf(`{"principals": [{"nodeIP": "100.64.0.1"}], "sshUsers": {"root": "", %q: %q}, "action": {"accept": true}}`, as, as))
		}
		ssh := `{"rules": [` + strings.Join(rules, ",") + `]}`
		if other, ok := m.instead[n.Name]; ok {
			ssh = other
		}
		_, _ = fmt.Fprintf(spec.Stdout, `{"SelfNode": {"Addresses": ["100.64.0.1/32"], "HomeDERP": 999},
			"PacketFilterRules": [{"SrcIPs": ["192.0.2.77"], "IPProto": [6], "DstPorts": [{"IP": "*", "Ports": {"First": %d, "Last": %d}}]}],
			"SSHPolicy": %s}`, m.filter, m.filter, ssh)
	case "tailscale debug prefs":
		_, _ = fmt.Fprintf(spec.Stdout, `{"RunSSH": %t}`, n.Name != "laptop")
	default:
		return -1, fmt.Errorf("not scripted: %s", cmd)
	}
	return 0, nil
}

var sshDevices = []engine.PlanDevice{
	{Name: "laptop", User: "alice@example.com"},
	{Name: "server", Tags: []string{"tag:prod", "tag:web"}, SSH: true},
	{Name: "desk", User: "alice@example.com", SSH: true},
}

func attachMarked(t *testing.T, m *markedLab, devices []engine.PlanDevice) *Lab {
	t.Helper()
	nodes := []sandbox.Node{{Name: ControlName, Role: sandbox.RoleService}}
	for _, d := range devices {
		nodes = append(nodes, sandbox.Node{Name: d.Name, Role: sandbox.RoleTailnetNode})
	}
	l, err := New(Config{Sandbox: m, Wait: engine.Wait{Bound: 50 * time.Millisecond, Poll: 5 * time.Millisecond}}).Attach(t.Context(), nodes, engine.LabPlan{Devices: devices})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A lab that another process reopens still knows which devices run an SSH server,
// and as whom: it marks the policy for each, and waits for each.
func TestAttachKnowsItsSSHServers(t *testing.T) {
	m := &markedLab{}
	l := attachMarked(t, m, sshDevices)
	for i, n := range l.Nodes() {
		if n.SSH != sshDevices[i].SSH {
			t.Errorf("%s runs an SSH server: %t", n.Name, n.SSH)
		}
	}
	const pol = `{"tagOwners": {"tag:prod": [], "tag:web": []}, "grants": []}`
	applied, err := l.Apply(t.Context(), []byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.Parse(applied)
	if err != nil || m.set != string(applied) {
		t.Fatalf("%v; headscale has\n%s\nnot\n%s", err, m.set, applied)
	}
	var marked []string
	for _, r := range f.Policy.SSH {
		if !slices.Equal(r.Src, r.Dst) || r.Users[0] != engine.SSHMarkerLogin(m.filter) {
			t.Errorf("the marker's rule is %+v", r)
		}
		marked = append(marked, r.Src...)
	}
	if want := []string{"alice@example.com", "tag:prod"}; !slices.Equal(marked, want) {
		t.Errorf("marked for %v, want %v: each server's owner or first tag", marked, want)
	}
	// What was added is there for the user to see.
	if _, ops := l.Applied(); len(ops) != 4 {
		t.Errorf("operations %+v, want the filter's marker, the ssh section and two rules", ops)
	}
	for _, n := range l.Nodes() {
		if s, err := l.SSHServer(t.Context(), n); err != nil || s.On != n.SSH || !s.Current {
			t.Errorf("%s: %+v, %v", n.Name, s, err)
		}
	}

	// A device that runs no server needs no SSH policy. One that does, does.
	m.instead = map[string]string{"laptop": "null"}
	if _, err := l.Apply(t.Context(), []byte(pol)); err != nil {
		t.Errorf("laptop has no SSH policy, and runs no server: %v", err)
	}
	m.instead = map[string]string{"desk": "null"}
	_, err = l.Apply(t.Context(), []byte(pol))
	if want := "node desk: its SSH policy doesn't hold the marker yet (waited 50ms)"; !errors.Is(err, engine.ErrNotReady) || !strings.Contains(err.Error(), want) {
		t.Errorf("desk has no SSH policy: %v, want %q", err, want)
	}

	// With no server, the policy gets the filter's marker alone.
	m = &markedLab{}
	if applied, err := attachMarked(t, m, sshDevices[:1]).Apply(t.Context(), []byte(pol)); err != nil || strings.Contains(string(applied), "ssh") {
		t.Errorf("%v, applied %s", err, applied)
	}
}

func TestStillHoldsNeedsBothMarkers(t *testing.T) {
	m := &markedLab{}
	l := attachMarked(t, m, sshDevices)
	if err := l.StillHolds(t.Context()); err == nil {
		t.Error("holds a policy before any was applied")
	}
	if _, err := l.Apply(t.Context(), []byte(`{"grants": []}`)); err != nil {
		t.Fatal(err)
	}
	filter, ssh := m.filter, m.ssh
	for name, c := range map[string]struct {
		change func()
		holds  bool
	}{
		"both":                      {func() {}, true},
		"another filter":            {func() { m.filter++ }, false},
		"another SSH policy":        {func() { m.ssh = []string{engine.SSHMarkerLogin(filter + 1)} }, false},
		"no SSH policy on a server": {func() { m.instead = map[string]string{"server": "null"} }, false},
		"one that can't be read":    {func() { m.instead = map[string]string{"server": `{"rules": 1}`} }, false},
		"none on laptop, no server": {func() { m.instead = map[string]string{"laptop": "null"} }, true},
	} {
		m.filter, m.ssh, m.instead = filter, ssh, nil
		c.change()
		if err := l.StillHolds(t.Context()); (err == nil) != c.holds {
			t.Errorf("%s: %v, want it to hold: %t", name, err, c.holds)
		} else if strings.Contains(name, "read") && strings.Contains(err.Error(), "another process") {
			t.Errorf("%s: %v, and no other process did that", name, err)
		}
	}
}
