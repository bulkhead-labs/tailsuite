package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

const marker = login.MarkerPrefix + "41234"

func sshPolicy(t *testing.T, src string) SSHPolicy {
	t.Helper()
	nm, err := ParseNetmap([]byte(`{"SSHPolicy": ` + src + `}`))
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	return nm.SSH
}

func TestParseSSHPolicy(t *testing.T) {
	nm, err := ParseNetmap([]byte(netmapJSON))
	if err != nil || nm.SSH.Unreadable != nil || len(nm.SSH.Rules) != 0 {
		t.Errorf("a netmap without one: %+v, %v", nm.SSH, err)
	}
	for _, src := range []string{`null`, `{}`, `{"rules": null}`, `{"rules": []}`} {
		if p := sshPolicy(t, src); p.Unreadable != nil || len(p.Rules) != 0 || p.HasMarker(41234) {
			t.Errorf("%s: %+v, want a policy with no rule", src, p)
		}
	}

	// A node's own, as headscale 0.29.6 and tailscale 1.102.5 printed it.
	p := sshPolicy(t, compiledSSH)
	if p.Unreadable != nil || len(p.Rules) != 4 {
		t.Fatalf("got %+v", p)
	}
	if !p.HasMarker(41234) || p.HasMarker(41235) || p.HasMarker(4123) {
		t.Error("marker: want 41234's only")
	}
	if got := p.markerPorts(); !slices.Equal(got, []uint16{41234}) {
		t.Errorf("marker ports %v", got)
	}
	for _, c := range []struct {
		from, as string
		want     bool
	}{
		{"100.64.0.3", "root", true},          // laptop
		{"100.64.0.3", "ops", true},           // laptop, once it completes a check
		{"100.64.0.3", "deploy", false},       // laptop
		{"100.64.0.6", "deploy", true},        // phone
		{"fd7a:115c:a1e0::6", "deploy", true}, // phone
		{"100.64.0.6", "root", false},         // phone
		{"100.64.0.4", "root", false},         // server itself, which only the marker names
		{"100.64.0.9", "root", false},         // nobody's
	} {
		if got := p.MayAccept([]netip.Addr{netip.MustParseAddr(c.from)}, c.as); got != c.want {
			t.Errorf("may let %s in as %s: %t, want %t", c.from, c.as, got, c.want)
		}
	}

	// What can't be read has no marker, lets anyone in for all that's known, and
	// doesn't keep the rest of the netmap from being read.
	for _, src := range []string{
		`"none"`, `[]`, `7`, `{"rules": {}}`, `{"rules": ["accept"]}`,
		`{"rules": [{"sshUsers": ["` + marker + `"]}]}`,
		`{"rules": [{"sshUsers": {"` + marker + `": true}}]}`,
		`{"rules": [{"sshUsers": {"` + marker + `": "x"}}, {"principals": "*"}]}`,
		`{"rules": [{"sshUsers": {"` + marker + `": "x"}, "action": "accept"}]}`,
	} {
		p := sshPolicy(t, src)
		if p.Unreadable == nil || p.HasMarker(41234) || !p.MayAccept([]netip.Addr{netip.MustParseAddr("100.64.0.9")}, "root") {
			t.Errorf("%s: %+v, want it unreadable", src, p)
		}
	}
}

func TestMayAccept(t *testing.T) {
	const (
		from   = `"principals": [{"nodeIP": "100.64.0.1"}, {"nodeIP": "fd7a:115c:a1e0::1"}]`
		accept = `"action": {"accept": true}`
	)
	self := []netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")}
	for name, c := range map[string]struct {
		rules string
		login string
		want  bool
	}{
		"no rule":                    {``, "root", false},
		"its login":                  {`{` + from + `, "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"its login, as itself":       {`{` + from + `, "sshUsers": {"root": "="}, ` + accept + `}`, "root", true},
		"its login, as another":      {`{` + from + `, "sshUsers": {"root": "nobody"}, ` + accept + `}`, "root", true},
		"another login":              {`{` + from + `, "sshUsers": {"deploy": "deploy"}, ` + accept + `}`, "root", false},
		"any login":                  {`{` + from + `, "sshUsers": {"*": "="}, ` + accept + `}`, "deploy", true},
		"any login but root":         {`{` + from + `, "sshUsers": {"*": "=", "root": ""}, ` + accept + `}`, "root", false},
		"any but root, and it isn't": {`{` + from + `, "sshUsers": {"*": "=", "root": ""}, ` + accept + `}`, "deploy", true},
		"no logins":                  {`{` + from + `, "sshUsers": null, ` + accept + `}`, "root", false},
		"its IPv6 address alone":     {`{"principals": [{"nodeIP": "fd7a:115c:a1e0::1"}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"another device":             {`{"principals": [{"nodeIP": "100.64.0.2"}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", false},
		"nobody":                     {`{"principals": [], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", false},
		"a later rule": {`{"principals": [{"nodeIP": "100.64.0.2"}], "sshUsers": {"root": "root"}, ` + accept + `},
			{` + from + `, "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"the marker's rule": {`{` + from + `, "sshUsers": {"root": "", "` + marker + `": "` + marker + `"}, ` + accept + `}`, "root", false},
		"a refusal":         {`{` + from + `, "sshUsers": {"root": "root"}, "action": {"reject": true}}`, "root", false},

		// What nobody here can tell counts as yes.
		"a check":                       {`{` + from + `, "sshUsers": {"root": "root"}, "action": {"holdAndDelegate": "https://unused/"}}`, "root", true},
		"a refusal that also asks":      {`{` + from + `, "sshUsers": {"root": "root"}, "action": {"reject": true, "holdAndDelegate": "https://unused/"}}`, "root", true},
		"no action":                     {`{` + from + `, "sshUsers": {"root": "root"}}`, "root", true},
		"every device":                  {`{"principals": [{"any": true}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"a device by its ID":            {`{"principals": [{"node": "n1"}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"a user":                        {`{"principals": [{"userLogin": "bob@example.com"}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"another device, and something": {`{"principals": [{"nodeIP": "100.64.0.2", "new": 1}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"an address nobody can read":    {`{"principals": [{"nodeIP": "100.64.0.0/10"}], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
		"a principal that's null":       {`{"principals": [null], "sshUsers": {"root": "root"}, ` + accept + `}`, "root", true},
	} {
		p := sshPolicy(t, `{"rules": [`+c.rules+`]}`)
		if p.Unreadable != nil {
			t.Errorf("%s: %v", name, p.Unreadable)
		} else if got := p.MayAccept(self, c.login); got != c.want {
			t.Errorf("%s: may accept %s: %t, want %t", name, c.login, got, c.want)
		}
	}
	p := sshPolicy(t, `{"rules": [{"principals": [{"nodeIP": "100.64.0.2"}], "sshUsers": {"root": "root"}, `+accept+`}]}`)
	for _, from := range [][]netip.Addr{nil, {{}}, {{}, {}}} {
		if !p.MayAccept(from, "root") {
			t.Errorf("a device whose address isn't known (%v) can't be ruled out", from)
		}
	}
}

func TestWithSSHMarker(t *testing.T) {
	type rule = policy.SSHRule
	of := func(id string) rule {
		return rule{Action: "accept", Src: []string{id}, Dst: []string{id}, Users: []string{marker}}
	}
	theirs := rule{Action: "accept", Src: []string{"group:eng"}, Dst: []string{"tag:prod"}, Users: []string{"root"}}
	const section = `[{"action": "accept", "src": ["group:eng"], "dst": ["tag:prod"], "users": ["root"]}]`
	for name, c := range map[string]struct {
		src     string
		servers []string
		rules   []rule
		owners  map[string][]string
	}{
		"beside the user's rules": {`{"tagOwners": {"tag:prod": ["autogroup:admin"]}, "ssh": ` + section + `}`, []string{"tag:prod"},
			[]rule{theirs, of("tag:prod")}, map[string][]string{"tag:prod": {"autogroup:admin"}}},
		"an empty section": {`{"tagOwners": {"tag:prod": []}, "ssh": []}`, []string{"tag:prod"},
			[]rule{of("tag:prod")}, map[string][]string{"tag:prod": {}}},
		"no section, and an owner's own server": {`{}`, []string{"alice@example.com"},
			[]rule{of("alice@example.com")}, nil},
		"each identity once, sorted": {`{"tagOwners": {"tag:a": [], "tag:b": []}}`, []string{"tag:b", "alice@example.com", "tag:a", "tag:b"},
			[]rule{of("alice@example.com"), of("tag:a"), of("tag:b")}, map[string][]string{"tag:a": {}, "tag:b": {}}},
		"a tag the policy doesn't define": {`{"tagOwners": {"tag:prod": ["autogroup:admin"]}}`, []string{"tag:prod", "tag:x"},
			[]rule{of("tag:prod"), of("tag:x")}, map[string][]string{"tag:prod": {"autogroup:admin"}, "tag:x": {}}},
		"a policy that defines none": {`{"grants": []}`, []string{"tag:x", "tag:y"},
			[]rule{of("tag:x"), of("tag:y")}, map[string][]string{"tag:x": {}, "tag:y": {}}},
		"the file's own spelling": {`{"TagOwners": {"tag:prod": []}, "SSH": ` + section + `}`, []string{"tag:x"},
			[]rule{theirs, of("tag:x")}, map[string][]string{"tag:prod": {}, "tag:x": {}}},
	} {
		src := "// kept\n" + c.src
		out, ops, err := WithSSHMarker([]byte(src), 41234, c.servers)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		f, err := policy.Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		same := func(a, b any) bool {
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return string(x) == string(y)
		}
		if !same(f.Policy.SSH, c.rules) || !same(f.Policy.TagOwners, c.owners) || len(f.Unknown) != 0 {
			t.Errorf("%s:\n%s", name, out)
		}
		if !strings.HasPrefix(string(out), "// kept") {
			t.Errorf("%s: comment lost:\n%s", name, out)
		}
		if again, err := ApplyPatch([]byte(src), ops); err != nil || string(again) != string(out) {
			t.Errorf("%s: the operations give\n%s\n(%v), not\n%s", name, again, err, out)
		}
		for _, op := range ops {
			if op.Note != SSHMarkerNote {
				t.Errorf("%s: op %+v isn't labelled", name, op)
			}
		}
	}

	if out, ops, err := WithSSHMarker([]byte(`{"ssh": null}`), 41234, nil); err != nil || len(ops) != 0 || string(out) != `{"ssh": null}` {
		t.Errorf("no SSH server: %s, %+v, %v", out, ops, err)
	}
	// A rule of the user's that a wait would take for the marker, and sections no
	// rule can be added to.
	for _, src := range []string{
		`{"ssh": [{"action": "accept", "src": ["tag:a"], "dst": ["tag:a"], "users": ["root", "` + marker + `"]}]}`,
		`{"ssh": [{"action": "accept", "src": ["tag:a"], "dst": ["tag:a"], "users": [" ` + login.MarkerPrefix + `1"]}]}`,
		`{"ssh": null}`, `{"tagOwners": null}`, `{`,
	} {
		if out, _, err := WithSSHMarker([]byte(src), 41234, []string{"tag:a"}); err == nil {
			t.Errorf("%s: marked, as %s", src, out)
		}
	}
	if login.CanBeAccount(SSHMarkerLogin(41234)) || SSHMarkerLogin(41234) != marker {
		t.Errorf("the marker is %q, and a node could have that account", SSHMarkerLogin(41234))
	}
}

func TestNewMarkerPortSkipsSSHMarkers(t *testing.T) {
	// Every port but two has an SSH marker, and the filter's marker is on one of
	// those two.
	free, filter := uint16(41500), uint16(50000)
	var rules []SSHRule
	for p := uint16(markerPortMin); p < markerPortMax; p++ {
		if p != free && p != filter {
			rules = append(rules, SSHRule{Users: map[string]string{"root": "", SSHMarkerLogin(p): SSHMarkerLogin(p)}})
		}
	}
	nm := Netmap{SSH: SSHPolicy{Rules: rules}, Filter: markedFilter(filter)}
	if got, err := NewMarkerPort([]Netmap{{}, nm}); err != nil || got != free {
		t.Errorf("got %d, %v; the only free port is %d", got, err, free)
	}
	nm.SSH.Rules = append(nm.SSH.Rules, SSHRule{Users: map[string]string{SSHMarkerLogin(free): ""}})
	if got, err := NewMarkerPort([]Netmap{nm}); err == nil {
		t.Errorf("got %d with every port taken", got)
	}
	// Other names aren't markers.
	odd := SSHPolicy{Rules: []SSHRule{{Users: map[string]string{"*": "=", "41234": "x", login.MarkerPrefix: "x", login.MarkerPrefix + "x": "x", login.MarkerPrefix + "70000": "x"}}}}
	if got := odd.markerPorts(); len(got) != 0 {
		t.Errorf("markers on %v", got)
	}
}

func markedFilter(port uint16) Filter {
	return Filter{Rules: []FilterRule{{SrcIPs: []string{"192.0.2.77"}, IPProto: []int{6}, DstPorts: []DstPort{{IP: "*", Ports: PortRange{port, port}}}}}}
}

func markedSSH(port uint16) SSHPolicy {
	return SSHPolicy{Rules: []SSHRule{{Users: map[string]string{SSHMarkerLogin(port): SSHMarkerLogin(port)}}}}
}

func TestWaitReadyNeedsTheSSHMarker(t *testing.T) {
	const port = 41234
	nodes := []Node{{Name: "laptop"}, {Name: "server", SSH: true}, {Name: "db", SSH: true}}
	w := Wait{Bound: 60 * time.Millisecond, Poll: 5 * time.Millisecond}
	// wait has server hold a policy from some poll on, none before that, and laptop
	// none at all.
	wait := func(p SSHPolicy, from int) error {
		polls := 0
		return WaitReady(context.Background(), nodes, func(_ context.Context, i int) (Netmap, error) {
			m := Netmap{SelfHomeDERP: 1, Filter: markedFilter(port)}
			switch nodes[i].Name {
			case "server":
				if polls++; polls >= from {
					m.SSH = p
				}
			case "db":
				m.SSH = markedSSH(port)
			}
			return m, nil
		}, port, w)
	}
	if err := wait(markedSSH(port), 1); err != nil {
		t.Errorf("both servers hold it: %v", err)
	}
	if err := wait(markedSSH(port), 4); err != nil {
		t.Errorf("server holds it on a later poll: %v", err)
	}
	for name, c := range map[string]struct {
		policy SSHPolicy
		says   string
	}{
		"no policy":              {SSHPolicy{}, "its SSH policy doesn't hold the marker yet"},
		"an earlier apply's":     {markedSSH(port - 1), "its SSH policy doesn't hold the marker yet"},
		"rules and no marker":    {SSHPolicy{Rules: []SSHRule{{Users: map[string]string{"*": "="}}}}, "its SSH policy doesn't hold the marker yet"},
		"a marker that's no one": {SSHPolicy{Rules: []SSHRule{{Users: map[string]string{SSHMarkerLogin(port): ""}}}}, "its SSH policy doesn't hold the marker yet"},
		"one nobody can read":    {parseSSHPolicy([]byte(`{"rules": 7}`)), "reading the SSH policy"},
	} {
		err := wait(c.policy, 1)
		var nr *NotReadyError
		if !errors.As(err, &nr) || nr.Node != "server" || !strings.Contains(nr.Reason, c.says) || !strings.Contains(nr.Reason, "(waited 60ms)") {
			t.Errorf("%s: %v, want server not ready at the bound: %s", name, err, c.says)
		}
	}
}

func TestReadSSHServer(t *testing.T) {
	nm := Netmap{SSH: markedSSH(41234)}
	for prefs, on := range map[string]bool{`{"RunSSH": true, "WantRunning": true}`: true, `{"RunSSH": false}`: false} {
		s, err := ReadSSHServer([]byte(prefs), nm, 41234)
		if err != nil || s.On != on || !s.Current || len(s.Policy.Rules) != 1 {
			t.Errorf("%s: %+v, %v", prefs, s, err)
		}
	}
	if s, err := ReadSSHServer([]byte(`{"RunSSH": true}`), nm, 41235); err != nil || s.Current {
		t.Errorf("another apply's policy: %+v, %v", s, err)
	}
	for _, prefs := range []string{``, `{}`, `null`, `{"RunSSH": null}`, `{"RunSSH": "yes"}`} {
		if s, err := ReadSSHServer([]byte(prefs), nm, 41234); err == nil {
			t.Errorf("%q: read as %+v", prefs, s)
		}
	}
	if s, err := ReadSSHServer([]byte(`{"RunSSH": true}`), Netmap{SSH: parseSSHPolicy([]byte(`7`))}, 41234); err == nil {
		t.Errorf("a policy nobody can read: %+v", s)
	}
}

// compiledSSH is server's own SSH policy in the lab of internal/engine/sshlogins,
// with 41234 as the marker's port.
const compiledSSH = `{"rules": [
	{"action": {"holdAndDelegate": "https://tailsuite-headscale:443/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID?local_user=$LOCAL_USER"}, "principals": [{"nodeIP": "100.64.0.3"}, {"nodeIP": "100.64.0.5"}, {"nodeIP": "fd7a:115c:a1e0::3"}, {"nodeIP": "fd7a:115c:a1e0::5"}], "sshUsers": {"ops": "ops", "root": ""}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.3"}, {"nodeIP": "100.64.0.5"}, {"nodeIP": "fd7a:115c:a1e0::3"}, {"nodeIP": "fd7a:115c:a1e0::5"}], "sshUsers": {"root": "root"}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.6"}, {"nodeIP": "fd7a:115c:a1e0::6"}], "sshUsers": {"*": "=", "root": ""}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.4"}, {"nodeIP": "fd7a:115c:a1e0::4"}], "sshUsers": {"root": "", "tailsuite-marker-41234": "tailsuite-marker-41234"}}
]}`
