package suite

import (
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Traffic that gets through proves an open path past a rule the engine's
// copy leaves out whole, and past nothing else. Each policy goes through
// the engines' real lowerings. The pair is laptop (alice's) to server
// (tag:prod).
func TestNeedsOpenProvable(t *testing.T) {
	const (
		exact    = "exact"          // nothing refused
		leftOut  = "left out"       // refused, only by whole rules left out
		other    = "another reason" // refused, by something else too
		runGone  = "the run is refused"
		allowAll = `{"src": ["*"], "dst": ["*"], "ip": ["tcp:9000"]}`
		sets     = `"ipsets": {"ipset:office": ["add 192.0.2.0/24"]}, "postures": {"posture:mac": ["node:os == 'macos'"]}, `
		tags     = `"tagOwners": {"tag:prod": [], "tag:db": []}, `
	)
	for name, c := range map[string]struct {
		policy               string
		headscale, tailscale string
	}{
		"every rule kept as written": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"]}]`, exact, exact,
		},
		"a grant naming an IP set": {
			sets + `"grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["ipset:office"], "ip": ["*"]}]`, leftOut, leftOut,
		},
		"the same, for another user": {
			sets + `"grants": [` + allowAll + `, {"src": ["bob@example.com"], "dst": ["ipset:office"], "ip": ["*"]}]`, exact, exact,
		},
		"an ACL naming an IP set": {
			sets + `"grants": [` + allowAll + `], "acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["ipset:office:*"]}]`, leftOut, leftOut,
		},
		"an ACL with another action": {
			sets + `"grants": [` + allowAll + `], "acls": [{"action": "drop", "src": ["alice@example.com"], "dst": ["ipset:office:*"]}]`, other, other,
		},
		"an SSH rule naming an IP set": {
			sets + `"grants": [` + allowAll + `], "ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["ipset:office"], "users": ["root"]}]`, leftOut, leftOut,
		},
		"the section in another case": {
			sets + `"Grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["ipset:office"], "ip": ["*"]}]`, leftOut, leftOut,
		},
		"a left-out rule with a posture condition of its own": {
			sets + `"grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["ipset:office"], "srcPosture": ["posture:mac"], "ip": ["*"]}]`, leftOut, leftOut,
		},
		"a posture condition removed from a rule that stays": {
			sets + `"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "srcPosture": ["posture:mac"], "ip": ["tcp:80"]}]`, other, other,
		},
		"one of each": {
			sets + `"grants": [{"src": ["alice@example.com"], "dst": ["ipset:office"], "ip": ["*"]}, {"src": ["alice@example.com"], "dst": ["tag:prod"], "srcPosture": ["posture:mac"], "ip": ["tcp:80"]}]`, other, other,
		},
		// headscale leaves the first rule out, keeps the second, and records no
		// change for it: Refusals name only the first rule, so they can't say.
		"a refused autogroup in a left-out rule and in one that stays": {
			sets + `"grants": [{"src": ["autogroup:member"], "dst": ["ipset:office"], "ip": ["*"]}, {"src": ["autogroup:member"], "dst": ["tag:prod"], "ip": ["tcp:80"]}]`, other, runGone,
		},
		"a refused autogroup only in a left-out rule": {
			sets + `"grants": [` + allowAll + `, {"src": ["autogroup:member"], "dst": ["ipset:office"], "ip": ["*"]}]`, leftOut, runGone,
		},
		"a tailnet IPv4 address": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["100.64.0.9"], "ip": ["tcp:80"]}]`, other, exact,
		},
		"a tailnet IPv6 address": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["fd7a:115c:a1e0::9"], "ip": ["tcp:80"]}]`, other, other,
		},
		"an app grant": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"], "app": {"example.com/cap/x": [{}]}}]`, other, other,
		},
		// A port that can be read doesn't make the rest of the rule something
		// the lab can do (0055).
		"a grant through a router": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80-90"], "via": ["tag:db"]}]`, other, other,
		},
		"a grant to the internet, which isn't about this pair": {
			`"grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["80"]}]`, exact, exact,
		},
		"a grant to a service": {
			`"grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["svc:web"], "ip": ["tcp:80"]}]`, other, other,
		},
		"a node attribute": {
			`"grants": [` + allowAll + `], "nodeAttrs": [{"target": ["tag:prod"], "attr": ["randomize-client-port"]}]`, other, other,
		},
	} {
		for _, e := range []struct {
			engine string
			want   string
		}{{headscale.Name, c.headscale}, {tailscale.Name, c.tailscale}} {
			t.Run(name+" on "+e.engine, func(t *testing.T) {
				p, _ := startup(t)
				f, err := policy.Parse([]byte("{" + tags + c.policy + "}"))
				if err != nil {
					t.Fatal(err)
				}
				p.Tailnet.Policy = f
				lower, caps := headscale.Lower, headscale.New(headscale.Config{}).Capabilities()
				if e.engine == tailscale.Name {
					lower, caps = tailscale.Lower, tailscale.New(tailscale.Config{}).Capabilities()
				}
				low, err := lower(p.Tailnet)
				if err != nil {
					t.Fatal(err)
				}
				if low.Refused() != (e.want == runGone) {
					t.Fatalf("the lowering's refusals: %v", low.Refusals)
				}
				if low.Refused() {
					return
				}
				n := NewPlanner(p.Tailnet, caps, low).Needs(Test{Port: 80}, Pair{From: "laptop", To: "server"})
				got := other
				switch {
				case len(n.Refused) == 0:
					got = exact
				case n.OpenProvable:
					got = leftOut
				}
				if got != e.want {
					t.Errorf("%s, want %s: %+v\nchanges %+v", got, e.want, n, low.Changes)
				}
				if got == exact && !n.OpenProvable {
					t.Error("an open path can't be proven on an exact copy")
				}
			})
		}
	}
	// A change of an unknown kind is never a rule left out.
	p, _ := startup(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	low := engine.Lowering{Engine: "headscale", Changes: []engine.Change{{Pointer: "/grants/2", Kind: "new-kind", Src: []string{"*"}, Dst: []string{"*"}}}}
	if n := NewPlanner(p.Tailnet, caps, low).Needs(Test{Port: 80}, Pair{From: "laptop", To: "server"}); len(n.Refused) != 1 || n.OpenProvable {
		t.Errorf("a change of an unknown kind: %+v", n)
	}
}
