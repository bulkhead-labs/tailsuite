package tailscale

import (
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// kernels answer the guard's questions for nodes whose way out is the lab's own
// network, by the lines they were given. That's about what the engine asks for, and
// never evidence of what a kernel does: TestTheGuardOnARealKernel has a real one.
type kernels struct {
	mu    sync.Mutex
	given map[string][]string // by the node's name
}

func (k *kernels) answer(n sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	var in []byte
	if spec.Stdin != nil {
		in, _ = io.ReadAll(spec.Stdin)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	reject := func(why string) (int, error) {
		_, _ = io.WriteString(spec.Stderr, "RTNETLINK answers: "+why+"\n")
		return 2, nil
	}
	say := func(format string, args ...any) (int, error) {
		_, _ = fmt.Fprintf(spec.Stdout, format, args...)
		return 0, nil
	}
	out := ""
	names := slices.Sorted(maps.Keys(n.Addrs))
	lab := fmt.Sprintf("eth%d", slices.Index(names, labNetwork))
	switch cmd := strings.Join(spec.Cmd[1:], " "); {
	case cmd == "-o -4 addr show":
		for i, name := range names {
			bits := map[bool]int{true: 16, false: 24}[name == labNetwork]
			out += fmt.Sprintf("%d: eth%d    inet %s/%d scope global eth%d\n", i+2, i, n.Addrs[name], bits, i)
		}
	case cmd == "-o -d link show":
		for i, name := range names {
			kind := map[bool]string{true: "veth", false: "macvlan mode bridge"}[name == labNetwork]
			out += fmt.Sprintf("%d: eth%d@if9: <UP> mtu 1500 \\    %s addrgenmode eui64\n", i+2, i, kind)
		}
	case cmd == "-batch -" && strings.HasPrefix(string(in), "route get "):
		for line := range strings.Lines(string(in)) {
			out += strings.Fields(line)[2] + " dev tailscale0 table 52 src 100.64.0.1\n"
		}
	case cmd == "-batch -":
		if k.given == nil {
			k.given = map[string][]string{}
		}
		k.given[n.Name] = strings.Split(strings.TrimSpace(string(in)), "\n")
	case cmd == "-4 -batch -":
		for _, line := range k.given[n.Name] {
			f := strings.Fields(line)
			switch {
			case f[0] == "rule": // rule add pref 100 iif …
				line = f[3] + ":	from all " + strings.Join(f[4:], " ")
			case len(f) > 8: // route add R dev I src A table T
				line = strings.Join([]string{f[2], "dev", f[4], "table", f[8], "scope link src", f[6]}, " ")
			default:
				line = strings.Join(f[2:], " ")
			}
			out += line + "\n"
		}
	case strings.HasPrefix(cmd, "route get "):
		to := netip.MustParseAddr(spec.Cmd[3])
		covers := func(r string) bool { p, err := netip.ParsePrefix(r); return err == nil && p.Contains(to) }
		has := func(line string) bool { return slices.Contains(k.given[n.Name], line) }
		mine := ""
		for _, line := range k.given[n.Name] {
			f := strings.Fields(line)
			if len(f) > 8 && covers(f[2]) {
				mine = f[4]
			}
			if f[2] == "throw" && covers(f[3]) && strings.Contains(cmd, " mark ") {
				return reject("Network unreachable")
			}
		}
		switch tailnets := strings.Contains(cmd, " iif "); {
		case mine != "":
			return say("%s dev %s table 171\n", to, mine)
		case tailnets && has("rule add pref 100 iif tailscale0 lookup 171"):
			return reject("Host is unreachable")
		}
		return say("%s via 172.18.0.1 dev %s src 172.18.0.4\n", to, lab)
	default:
		return -1, fmt.Errorf("not a question for a kernel: %s", cmd)
	}
	return say("%s", out)
}

// guarded is how many nodes were given a guard.
func (k *kernels) guarded() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.given)
}

// lose takes a node's last line of the guard away.
func (k *kernels) lose(node string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.given[node] = k.given[node][:len(k.given[node])-1]
}

// guard gives each device the guard, as Start does.
func guard(t *testing.T, sb sandbox.Sandbox, nodes []sandbox.Node, lans []engine.LAN) {
	t.Helper()
	for _, n := range nodes {
		if n.Role != sandbox.RoleTailnetNode {
			continue
		}
		if err := engine.Guard(t.Context(), sb, n, lans); err != nil {
			t.Fatal(err)
		}
	}
}

// A lab without a LAN has the guard too, and a name server of its own: before any of
// its devices joins (markedLab lets none join sooner), and when a run attaches to it.
func TestStartGuardsEveryDevice(t *testing.T) {
	const src = `{"tagOwners": {"tag:prod": [], "tag:web": []}, "grants": []}`
	m := newMarkedLab(t)
	l, err := m.start(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if n := m.nodeSpecs[0]; len(m.nodeSpecs) != len(sshDevices)+1 || n.Name != ResolverName || n.Role != sandbox.RoleService || !slices.Equal(n.Entrypoint, []string{control.AgentPath, "resolve"}) || n.Resolver.IsValid() {
		t.Errorf("the lab started %d nodes, and first %+v, want its name server", len(m.nodeSpecs), n)
	}
	want := []string{"route add unreachable default table 171", "rule add pref 100 iif tailscale0 lookup 171", "rule add pref 102 to 172.18.0.0/16 lookup main", "route replace throw 100.64.0.0/10 metric 4096"}
	nodes := []sandbox.Node{{Name: ResolverName, Role: sandbox.RoleService}}
	for i, n := range l.Nodes() {
		nodes = append(nodes, n.Sandbox)
		if at := m.nodeSpecs[i+1].Resolver; at != netip.MustParseAddr("172.18.0.2") {
			t.Errorf("%s asks %s for names, and the lab's name server is 172.18.0.2", n.Name, at)
		}
		if got := m.given[n.Name]; !slices.Equal(got, want) {
			t.Errorf("%s's guard is %q, want %q", n.Name, got, want)
		}
	}
	if err := checkPlan(engine.LabPlan{Devices: []engine.PlanDevice{{Name: ResolverName, Tags: []string{"tag:prod"}}}}); err == nil || !strings.Contains(err.Error(), "a device can't be named tailsuite-resolver") {
		t.Errorf("a device with the name server's name: %v", err)
	}
	attach := func() error {
		_, err := New(Config{Sandbox: m}).Attach(t.Context(), nodes, engine.LabPlan{Devices: sshDevices}, l.Marker(), 0)
		return err
	}
	if err := attach(); err != nil {
		t.Error(err)
	}
	for _, n := range l.Nodes() {
		m.given[n.Name] = want[1:]
		if err := attach(); err == nil || !strings.Contains(err.Error(), "node "+n.Name+": the guard around the lab isn't whole") {
			t.Errorf("attached though %s has no whole guard: %v", n.Name, err)
		}
		m.given[n.Name] = want
	}
	// One that has lost a line of it by the time it has joined stops the lab.
	for _, d := range sshDevices {
		m := newMarkedLab(t)
		m.unguards = d.Name
		if _, err := m.start(t, src); err == nil || !strings.Contains(err.Error(), "node "+d.Name+": the guard around the lab isn't whole") {
			t.Errorf("%s joined and lost a line of its guard, and the lab started: %v", d.Name, err)
		}
	}
}

// Until this engine builds one, a plan with an exit node starts nothing.
func TestNoExitNodeYet(t *testing.T) {
	in, err := engine.StandInAt("exit-1", netip.MustParsePrefix("198.51.100.0/28"))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPlan(engine.LabPlan{Devices: []engine.PlanDevice{{Name: "exit-1", Tags: []string{"tag:exit"}}}, Internet: &in}); err == nil || !strings.Contains(err.Error(), "builds no exit node yet") {
		t.Error(err)
	}
}
