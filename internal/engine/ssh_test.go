package engine

import (
	"net/netip"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/login"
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
		if p := sshPolicy(t, src); p.Unreadable != nil || len(p.Rules) != 0 {
			t.Errorf("%s: %+v, want a policy with no rule", src, p)
		}
	}

	// A node's own, as headscale 0.29.6 and tailscale 1.102.5 printed it.
	p := sshPolicy(t, compiledSSH)
	if p.Unreadable != nil || len(p.Rules) != 4 {
		t.Fatalf("got %+v", p)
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
		if p.Unreadable == nil || !p.MayAccept([]netip.Addr{netip.MustParseAddr("100.64.0.9")}, "root") {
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

// compiledSSH is server's own SSH policy in the lab of internal/engine/sshlogins,
// with 41234 as the marker's port.
const compiledSSH = `{"rules": [
	{"action": {"holdAndDelegate": "https://tailsuite-headscale:443/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID?local_user=$LOCAL_USER"}, "principals": [{"nodeIP": "100.64.0.3"}, {"nodeIP": "100.64.0.5"}, {"nodeIP": "fd7a:115c:a1e0::3"}, {"nodeIP": "fd7a:115c:a1e0::5"}], "sshUsers": {"ops": "ops", "root": ""}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.3"}, {"nodeIP": "100.64.0.5"}, {"nodeIP": "fd7a:115c:a1e0::3"}, {"nodeIP": "fd7a:115c:a1e0::5"}], "sshUsers": {"root": "root"}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.6"}, {"nodeIP": "fd7a:115c:a1e0::6"}], "sshUsers": {"*": "=", "root": ""}},
	{"action": {"accept": true, "allowAgentForwarding": true, "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}, "principals": [{"nodeIP": "100.64.0.4"}, {"nodeIP": "fd7a:115c:a1e0::4"}], "sshUsers": {"root": "", "tailsuite-marker-41234": "tailsuite-marker-41234"}}
]}`
