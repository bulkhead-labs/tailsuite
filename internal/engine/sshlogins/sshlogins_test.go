package sshlogins

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Each refused login has a twin that's accepted: the same account from another
// device, or the same device as another login. So it isn't refused because the
// server is down, or has no such account.
func TestEveryRefusedLoginHasATwin(t *testing.T) {
	rows := Rows()
	for _, r := range rows {
		if r.Accepted() || r.Check {
			continue
		}
		if !slices.ContainsFunc(rows, func(o Row) bool {
			return o.Accepted() && o.To == r.To && (o.As == r.As || o.From == r.From)
		}) {
			t.Errorf("%s: no accepted twin", r.Name())
		}
	}
}

func TestTheTableFitsTheLab(t *testing.T) {
	f, err := policy.Parse([]byte(Policy))
	if err != nil || len(f.Unknown) != 0 {
		t.Fatalf("%v, %+v", err, f.Unknown)
	}
	device := func(name string) (engine.PlanDevice, bool) {
		ds := Plan().Devices
		i := slices.IndexFunc(ds, func(d engine.PlanDevice) bool { return d.Name == name })
		if i < 0 {
			return engine.PlanDevice{}, false
		}
		return ds[i], true
	}
	for _, r := range Rows() {
		_, from := device(r.From)
		to, ok := device(r.To)
		if !from || !ok || !to.SSH || r.From == r.To {
			t.Errorf("%s: want two devices, and a server", r.Name())
		}
		if !login.CanBeAccount(r.As) {
			t.Errorf("%s: the lab can't make that account", r.Name())
		}
		if refused := r.Open && !r.Named; refused != (r.Says != "") {
			t.Errorf("%s: refused by the server: %t, and it says %q", r.Name(), refused, r.Says)
		}
	}
	if vault, _ := device("vault"); f.Policy.TagOwners[vault.Tags[0]] != nil {
		t.Error("the policy defines vault's tag, so no server's marker needs it defined")
	}
}

var described = []engine.Node{
	{Name: "laptop", IPv4: netip.MustParseAddr("100.64.0.1"), IPv6: netip.MustParseAddr("fd7a:115c:a1e0::1")},
	{Name: "phone", IPv4: netip.MustParseAddr("100.64.0.12"), IPv6: netip.MustParseAddr("fd7a:115c:a1e0::12")},
}

// The log says everything about a policy but what a reader could use.
func TestDescribe(t *testing.T) {
	s := engine.SSHServer{On: true, Current: true, Policy: engine.SSHPolicy{Rules: []engine.SSHRule{
		{Principals: []map[string]any{{"nodeIP": "100.64.0.1"}, {"nodeIP": "fd7a:115c:a1e0::12"}}, Users: map[string]string{"root": "", "*": "="}, Action: &engine.SSHAction{Accept: true}},
		{Principals: []map[string]any{{"nodeIP": "100.64.0.9"}, {"node": "nSECRET", "any": true}, {}}, Users: map[string]string{"ops": "ops"}, Action: &engine.SSHAction{HoldAndDelegate: "https://login.example.com/SECRET"}},
		{Action: &engine.SSHAction{Reject: true}},
		{Action: &engine.SSHAction{}},
		{},
	}}}
	const want = `on, with a policy of 5 rules, with the last apply's marker
  1. accept from [nodeIP laptop's IPv4, nodeIP phone's IPv6] as {"*": "=", "root": ""}
  2. hold and delegate from [nodeIP (no device's address), any (bool), node (no address), (2 fields in one), (0 fields in one)] as {"ops": "ops"}
  3. reject from [] as {}
  4. an action that does nothing from [] as {}
  5. no action from [] as {}`
	if got := Describe(s, described); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	got := Describe(engine.SSHServer{Policy: engine.SSHPolicy{Unreadable: errors.New("not a list")}}, nil)
	if want := "off, with a policy of 0 rules, without the last apply's marker\nit can't be read: not a list"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// serverLab is a lab whose servers give one answer.
type serverLab struct {
	engine.Lab
	server engine.SSHServer
	err    error
}

func (l serverLab) Nodes() []engine.Node { return described }

func (l serverLab) SSHServer(context.Context, engine.Node) (engine.SSHServer, error) {
	return l.server, l.err
}

// A server that couldn't be read isn't one that's off, with no rules.
func TestHeld(t *testing.T) {
	line, ok := Held(t.Context(), serverLab{server: engine.SSHServer{On: true}}, described[0])
	if want := "laptop's SSH server: on, with a policy of 0 rules, without the last apply's marker"; line != want || !ok {
		t.Errorf("got %q, %t; want %q", line, ok, want)
	}
	line, ok = Held(t.Context(), serverLab{err: errors.New("netmap of 100.64.0.12: exit 1")}, described[0])
	if want := "laptop's SSH server couldn't be read: netmap of phone: exit 1"; line != want || ok {
		t.Errorf("got %q, %t; want %q", line, ok, want)
	}
}

func TestClean(t *testing.T) {
	const text = "100.64.0.1:22 and 100.64.0.12, [fd7a:115c:a1e0::1]:22, fd7a:115c:a1e0::12, 100.64.0.123: visit https://login.example.com/a/SECRET, key tskey-auth-SECRET"
	want := "laptop:22 and phone, [laptop]:22, phone, (a tailnet address): visit (a link) key tskey-(hidden)"
	if got := Clean(text, described); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Clean("one\nssh://x/y\"", described); strings.Contains(got, "x/y") {
		t.Errorf("a link is left in %q", got)
	}
}
