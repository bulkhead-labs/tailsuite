package suite

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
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
			sets + `"grants": [` + allowAll + `], "acls": [{"action": "drop", "src": ["alice@example.com"], "dst": ["ipset:office:*"]}]`, runGone, runGone,
		},
		// It's left out, and it isn't about this traffic: an ssh rule opens no
		// network path (0065).
		"an SSH rule naming an IP set": {
			sets + `"grants": [` + allowAll + `], "ssh": [{"action": "accept", "src": ["ipset:office"], "dst": ["tag:prod"], "users": ["root"]}]`, exact, exact,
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
			sets + `"grants": [{"src": ["alice@example.com"], "dst": ["ipset:office", "autogroup:tagged"], "ip": ["*"]}, {"src": ["alice@example.com"], "dst": ["autogroup:tagged"], "ip": ["tcp:80"]}]`, other, runGone,
		},
		"a refused autogroup only in a left-out rule": {
			sets + `"grants": [` + allowAll + `, {"src": ["alice@example.com"], "dst": ["ipset:office", "autogroup:tagged"], "ip": ["*"]}]`, leftOut, leftOut,
		},
		"a tailnet IPv4 address": {
			`"grants": [{"src": ["alice@example.com"], "dst": ["100.64.0.9"], "ip": ["tcp:80"]}]`, other, other, // server has no ip:, so it could be it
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

// onEngine lowers a policy with an engine's real lowering, and reads what a
// pair needs there. refused says the lowering refused the whole run.
func onEngine(t *testing.T, name string, tailnet model.Tailnet, src string, pair Pair) (n Needs, refused bool) {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	tailnet.Policy = f
	lower, caps := headscale.Lower, headscale.New(headscale.Config{}).Capabilities()
	if name == tailscale.Name {
		lower, caps = tailscale.Lower, tailscale.New(tailscale.Config{}).Capabilities()
	}
	low, err := lower(tailnet)
	if err != nil {
		t.Fatal(err)
	}
	return NewPlanner(tailnet, caps, low).Needs(Test{Port: 80}, pair), low.Refused()
}

var bothEngines = []string{headscale.Name, tailscale.Name}

// nameLab is laptop, alice's, who is the owner; bobs-laptop; and two servers.
// Nothing is pinned but server.
func nameLab() model.Tailnet {
	return model.Tailnet{
		Users: []model.User{
			{Login: "alice@example.com", Roles: []string{"owner"}}, {Login: "bob@example.com", Roles: []string{"member"}},
		},
		Devices: []model.Device{
			{Name: "bobs-laptop", User: "bob@example.com"},
			{Name: "db", Tags: []string{"tag:db"}},
			{Name: "laptop", User: "alice@example.com"},
			{Name: "server", Tags: []string{"tag:prod"}, IPv4: "100.64.0.10"},
		},
	}
}

// A name in a rule that tailsuite can't tell is never "no device": each pair
// it could touch is REFUSED, and says which name and what to write instead
// (#187, 0056). The same rule spelled plainly, and the same rule for somebody
// else, leave the pair able to be proven.
func TestARuleNameTailsuiteCantReadIsRefused(t *testing.T) {
	const (
		unclear = "unclear" // refused for the name alone
		change  = "change"  // refused by the engine's own change in the rule
		removed = "removed" // the same, when the change is to leave the rule out
		leftOut = "left out"
		run     = "run" // the whole run is refused
	)
	const sections = `"tagOwners": {"tag:prod": [], "tag:db": []},
		"hosts": {"web": "100.64.0.20", "db": "100.64.0.9", "100.64.0.21": "192.0.2.1", "six": "fd7a:115c:a1e0::9"},
		"groups": {"group:plain": ["alice@example.com"], "group:other": ["bob@example.com"]%s}, `
	const notALogin = "it isn't a login as Tailscale's docs write one"
	for _, c := range []struct {
		id, groups           string
		why                  string
		headscale, tailscale string
	}{
		// The issue's four rows.
		{id: "user:*@example.com", why: "Tailscale reads it as the tailnet's members in that domain"},
		{id: "group:eng", groups: `"group:eng": ["user:*@example.com"]`, why: `group:eng has the member "user:*@example.com": Tailscale reads it`, tailscale: run},
		{id: "Alice@example.com", why: "it differs only in case from alice@example.com"},
		{id: "autogroup:admin", why: "autogroup:admin has the owner in it", headscale: leftOut, tailscale: run},
		// Logins.
		{id: "*@example.com", why: "part of it could be read as something other than a login"},
		{id: "bob#ext#@example.com", why: "it has a character that no login in Tailscale's docs has, and lab.yaml has no such user"},
		{id: "user:alice@example.com", why: notALogin},
		{id: "localpart:*@example.com", why: notALogin},
		{id: "alice@", why: notALogin},
		{id: " alice@example.com", why: notALogin},
		{id: "[alice@example.com]", why: "part of it could be read as something other than a login"},
		// Groups.
		{id: "group:eng", groups: `"group:eng": ["Alice@example.com"]`, why: `group:eng has the member "Alice@example.com": it differs only in case`},
		{id: "group:eng", groups: `"group:eng": ["bob@example.com", null]`, why: `group:eng has the member "": the entry is empty or null`, tailscale: run},
		{id: "group:none", why: "the policy doesn't define it", tailscale: run},
		{id: "group:security-team@example.com", why: "it's a group in an identity provider", tailscale: run},
		{id: "group:all employees@example.com", why: "it's a group in an identity provider", tailscale: run},
		{id: "group://partner/eng", why: "it's a group in another tailnet", tailscale: run},
		{id: "group:eng", groups: `"group:eng": ["*@example.com"]`, why: `group:eng has the member "*@example.com": part of it`},
		{id: "group:eng", groups: `"group:eng": ["bob@example.com"], "group:eng ": ["alice@example.com"]`, why: `the policy also defines "group:eng "`},
		{id: "group:Eng", groups: `"group:Eng": ["bob@example.com"], "group:eng": ["alice@example.com"]`, why: `the policy also defines "group:eng"`},
		{id: "group:a b", groups: `"group:a b": ["bob@example.com"]`, why: "its name has a character, such as a space"},
		{id: "group:a@b", groups: `"group:a@b": ["bob@example.com"]`, why: "its name has an @ in it"},
		// Addresses. headscale's own reason comes first for IPv4.
		{id: "100.64.0.0/24", why: "lab.yaml gives laptop no ip:", headscale: change},
		{id: "100.64.0.30", why: "lab.yaml gives laptop no ip:", headscale: change},
		{id: "web", why: `the policy's hosts say it's "100.64.0.20", and lab.yaml gives laptop no ip:`, headscale: change},
		{id: "db", why: "the policy's hosts and lab.yaml both have db", headscale: change},
		{id: "100.64.0.21", why: "the policy's hosts define a host with that name"},
		{id: "100.64.0.10/10", why: "its address isn't the first of its range"},
		{id: "100.64.0.1-100.64.0.9", why: "Tailscale's docs take a first-last range only in an IP set", headscale: removed},
		{id: "fd7a:115c:a1e0::/48", why: "the lab's probes are IPv4"},
		{id: "::/0", why: "the lab's probes are IPv4"},
		{id: "::ffff:100.64.0.30", why: "the lab's probes are IPv4"},
		{id: "fd7a:115c:a1e0::9", headscale: change, tailscale: change},
		{id: "six", headscale: change, tailscale: change},
	} {
		if c.headscale == "" {
			c.headscale = unclear
		}
		if c.tailscale == "" {
			c.tailscale = unclear
		}
		groups := ""
		if c.groups != "" {
			groups = ", " + c.groups
		}
		for _, side := range []struct {
			name, rule, as string
			pair           Pair
		}{
			{"source", `{"src": [%q], "dst": ["tag:prod"], "ip": ["tcp:80"]}`, "a source", Pair{From: "laptop", To: "server"}},
			{"destination", `{"src": ["tag:prod"], "dst": [%q], "ip": ["tcp:80"]}`, "a destination", Pair{From: "server", To: "laptop"}},
		} {
			// The second rule keeps something in the copy when the first is
			// left out; it's between two devices the pair isn't.
			src := func(id, groups string) string {
				return "{" + fmt.Sprintf(sections, groups) + `"grants": [` + fmt.Sprintf(side.rule, id) + `, {"src": ["tag:db"], "dst": ["tag:db"], "ip": ["tcp:9"]}]}`
			}
			for _, e := range bothEngines {
				t.Run(strings.TrimSpace(c.id)+c.groups+" as a "+side.name+" on "+e, func(t *testing.T) {
					want := c.headscale
					if e == tailscale.Name {
						want = c.tailscale
					}
					n, refused := onEngine(t, e, nameLab(), src(c.id, groups), side.pair)
					if refused != (want == run) {
						t.Fatalf("the run is refused: %v, want %s", refused, want)
					}
					if len(n.Refused) != 1 && want != run && want != leftOut || len(n.Refusals) != len(n.Refused) || len(n.Refused) == 0 {
						t.Fatalf("refused %q %+v, want one reason", n.Refused, n.Refusals)
					}
					// headscale's copy has no grant to every address (0071).
					everywhere := c.id == "::/0" && side.name == "destination" && e == headscale.Name
					if n.OpenProvable != (want == leftOut || want == removed || everywhere) {
						t.Errorf("OpenProvable is %v: %q", n.OpenProvable, n.Refused)
					}
					why, r := n.Refused[0], n.Refusals[0]
					switch want {
					case unclear:
						if r.Capability != UnclearName || n.Cause() != CauseUnclearName || r.Engine != "" || r.Rule != "/grants/0" || r.Change != "" || why != "rule /grants/0 "+r.Reason ||
							!strings.Contains(why, " names ") || !strings.Contains(why, strings.TrimSpace(c.id)) ||
							!strings.Contains(why, " as "+side.as+", and tailsuite can't tell whether that's laptop: "+c.why) {
							t.Errorf("the reason is %q (%+v)", why, r)
						}
					case leftOut:
						// headscale could copy it, if anybody knew who's an admin.
						if r.Capability != UnclearName || n.Cause() != CauseUnclearName || r.Engine != "" || !strings.Contains(why, c.why) {
							t.Errorf("the reason is %q (%+v)", why, r)
						}
					case change, removed:
						if slices.ContainsFunc(n.Refusals, func(r Refusal) bool { return r.Capability == UnclearName }) || n.Cause() != CauseEngine || !strings.Contains(why, "'s copy of the policy ") {
							t.Errorf("want only the engine's reason: %q", n.Refused)
						}
					}
					// The controls, on the same pair.
					for _, plain := range []string{"alice@example.com", "bob@example.com", "group:plain", "group:other"} {
						if n, refused := onEngine(t, e, nameLab(), src(plain, ""), side.pair); refused || len(n.Refused) != 0 || !n.OpenProvable {
							t.Errorf("the same rule for %s: run refused %v, %q", plain, refused, n.Refused)
						}
					}
				})
			}
		}
	}
}

// The forms that only one side, one device or one section can have.
func TestAnUnreadRuleIsRefusedWhereItCouldMatch(t *testing.T) {
	toServer, toLaptop, toBob := Pair{From: "laptop", To: "server"}, Pair{From: "server", To: "laptop"}, Pair{From: "laptop", To: "bobs-laptop"}
	const kept = `{"src": ["tag:db"], "dst": ["tag:db"], "ip": ["tcp:9"]}`
	for name, c := range map[string]struct {
		policy string
		pair   Pair
		why    string // "" is a pair that isn't refused
		noRun  bool   // headscale rejects the policy, so its lowering refuses the run (0072)
	}{
		"a tag in another case":              {policy: `"grants": [{"src": ["tag:db"], "dst": ["tag:Prod"], "ip": ["*"]}]`, pair: Pair{From: "db", To: "server"}, why: "it differs only in case from tag:prod"},
		"the same, for another device":       {policy: `"grants": [{"src": ["tag:db"], "dst": ["tag:Prod"], "ip": ["*"]}]`, pair: Pair{From: "db", To: "laptop"}},
		"a tag with a star":                  {policy: `"grants": [{"src": ["tag:*"], "dst": ["tag:prod"], "ip": ["*"]}]`, pair: toServer, why: "it isn't a form tailsuite can read"},
		"a tag with a space":                 {policy: `"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod "], "ip": ["*"]}]`, pair: toServer, why: `names "tag:prod " as a destination`},
		"brackets in an ACL":                 {policy: `"acls": [{"action": "accept", "src": ["tag:prod"], "dst": ["[Alice@example.com]:80"]}]`, pair: toLaptop, why: "names [Alice@example.com] as a destination"},
		"a login in an ACL's users":          {policy: `"acls": [{"action": "accept", "users": ["user:*@example.com"], "ports": ["tag:prod:80"]}]`, pair: toServer, why: "rule /acls/0 names user:*@example.com as a source"},
		"an ACL with no source":              {policy: `"acls": [{"action": "accept", "dst": ["tag:prod:80"]}, {"action": "accept", "src": ["tag:db"], "dst": ["tag:db:9"]}]`, pair: toServer, why: "rule /acls/0 has no src, or a null one"},
		"a grant with no source":             {policy: `"grants": [{"dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: "rule /grants/0 has no src, or a null one"},
		"a grant with a null source":         {policy: `"grants": [{"src": null, "dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: "Say who it's for, or remove the rule"},
		"a grant with a null destination":    {policy: `"grants": [{"src": ["alice@example.com"], "dst": null, "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: "has no dst, or a null one"},
		"the same, for another source":       {policy: `"grants": [{"src": ["bob@example.com"], "dst": null, "ip": ["*"]}, ` + kept + `]`, pair: toServer},
		"a grant from nobody":                {policy: `"grants": [{"src": [], "dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer},
		"a null in a list":                   {policy: `"grants": [{"src": [null], "dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: `names "" as a source`},
		"a plain name beside an odd one":     {policy: `"grants": [{"src": ["user:*@example.com", "alice@example.com"], "dst": ["tag:prod"], "ip": ["*"]}]`, pair: toServer},
		"the internet as a source":           {policy: `"grants": [{"src": ["autogroup:internet"], "dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: "names autogroup:internet as a source", noRun: true},
		"a name nothing defines":             {policy: `"grants": [{"src": ["alice@example.com"], "dst": ["svc:web"], "ip": ["*"]}]`, pair: toServer, why: "names svc:web as a destination"},
		"the same, beside a star":            {policy: `"grants": [{"src": ["alice@example.com"], "dst": ["*", "svc:web"], "ip": ["*"]}]`, pair: toServer, why: "names svc:web as a destination"},
		"autogroup:self as a source":         {policy: `"grants": [{"src": ["autogroup:Self"], "dst": ["tag:prod"], "ip": ["*"]}, ` + kept + `]`, pair: toServer, why: "names autogroup:Self as a source", noRun: true},
		"both sides":                         {policy: `"grants": [{"src": ["*@example.com"], "dst": ["user:*@example.com"], "ip": ["*"]}]`, pair: toBob, why: "names user:*@example.com as a destination"},
		"a node attribute on an odd login":   {policy: `"grants": [` + kept + `], "nodeAttrs": [{"target": ["user:*@example.com"], "attr": ["x"]}]`, pair: toServer, why: "leaves out /nodeAttrs/0"},
		"a node attribute with no target":    {policy: `"grants": [` + kept + `], "nodeAttrs": [{"attr": ["x"]}]`, pair: toServer, why: "leaves out /nodeAttrs/0"},
		"a node attribute with a null":       {policy: `"grants": [` + kept + `], "nodeAttrs": [{"target": null, "attr": ["x"]}]`, pair: toServer, why: "leaves out /nodeAttrs/0"},
		"a node attribute on another device": {policy: `"grants": [` + kept + `], "nodeAttrs": [{"target": ["bob@example.com"], "attr": ["x"]}]`, pair: toServer},
		"a node attribute on nobody":         {policy: `"grants": [` + kept + `], "nodeAttrs": [{"target": [], "attr": ["x"]}]`, pair: toServer},
	} {
		for _, e := range bothEngines {
			t.Run(name+" on "+e, func(t *testing.T) {
				n, refused := onEngine(t, e, nameLab(), `{"tagOwners": {"tag:prod": [], "tag:db": []}, `+c.policy+"}", c.pair)
				if want := c.noRun && e == headscale.Name; refused != want {
					t.Fatalf("the run is refused: %v, want %v", refused, want)
				} else if want {
					return
				}
				for _, r := range n.Refusals {
					// Nothing here is a name only an engine could take.
					if r.Engine != "" && r.Change == "" {
						t.Errorf("%s is blamed for %s: %q", r.Engine, r.Capability, n.Refused)
					}
				}
				if all := strings.Join(n.Refused, "; "); (all == "") != (c.why == "") || !strings.Contains(all, c.why) || n.OpenProvable != (c.why == "") {
					t.Errorf("refused for %q (open provable: %v), want %q", all, n.OpenProvable, c.why)
				}
			})
		}
	}

	// A role, for a user whose roles lab.yaml doesn't list. headscale leaves
	// the rule out and Tailscale's lowering refuses the run, so the planner is
	// asked alone.
	lab := nameLab()
	lab.Users[0].Roles = nil
	f, err := policy.Parse([]byte(`{"grants": [{"src": ["autogroup:auditor"], "dst": ["tag:prod"], "ip": ["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	lab.Policy = f
	pl := NewPlanner(lab, headscale.New(headscale.Config{}).Capabilities(), engine.Lowering{Engine: headscale.Name})
	if n := pl.Needs(Test{Port: 80}, toServer); len(n.Refused) != 1 || !strings.Contains(n.Refused[0], "lab.yaml lists no roles for alice@example.com") {
		t.Errorf("a role nobody listed: %q", n.Refused)
	}
	if n := pl.Needs(Test{Port: 80}, Pair{From: "bobs-laptop", To: "server"}); len(n.Refused) != 0 {
		t.Errorf("a role bob doesn't have: %q", n.Refused)
	}

	// A name in via. Both engines leave such a rule out for its via, which
	// is then the only reason given, so the planner is asked alone here too.
	for via, unclear := range map[string]bool{"tag:prod": false, "tag:prod ": true} {
		lab := nameLab()
		if lab.Policy, err = policy.Parse([]byte(`{"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["*"], "via": ["` + via + `"]}]}`)); err != nil {
			t.Fatal(err)
		}
		pl := NewPlanner(lab, headscale.New(headscale.Config{}).Capabilities(), engine.Lowering{Engine: headscale.Name})
		n := pl.Needs(Test{Port: 80}, toServer)
		if n.unclear() != unclear || strings.Contains(strings.Join(n.Refused, "; "), "routes via \"tag:prod \", and tailsuite can't tell what that is") != unclear {
			t.Errorf("via %q: %q", via, n.Refused)
		}
	}
}

// A range in a rule covers every device it surely holds, pinned or not, and
// any other it could hold is REFUSED. Only server is pinned.
func TestARangeCoversEveryDeviceItHolds(t *testing.T) {
	const from = "laptop"
	for id, want := range map[string]map[string]bool{ // refused, by destination
		"100.64.0.0/10": {"server": false, "db": false},
		"100.64.0.0/24": {"server": false, "db": true},
		"100.65.0.0/16": {"server": false, "db": true},
		"100.64.0.10":   {"server": false, "db": false},
		"192.0.2.0/24":  {"server": false, "db": false},
		"::/0":          {"server": true, "db": true},
		"fd7a::/16":     {"server": true, "db": true},
	} {
		for to, refused := range want {
			for _, e := range bothEngines {
				refused := refused
				if e == headscale.Name && strings.HasPrefix(id, "100.") && id != "100.64.0.0/10" {
					refused = true // it can't give a device its address (#67)
				}
				src := `{"tagOwners": {"tag:prod": [], "tag:db": []}, "grants": [{"src": ["alice@example.com"], "dst": ["` + id + `"], "ip": ["tcp:80"]}, {"src": ["tag:db"], "dst": ["tag:db"], "ip": ["tcp:9"]}]}`
				n, run := onEngine(t, e, nameLab(), src, Pair{From: from, To: to})
				if run || (len(n.Refused) > 0) != refused {
					t.Errorf("%s to %s on %s: refused %q, want %v", id, to, e, n.Refused, refused)
				}
			}
		}
	}
}

// A login lab.yaml has is that user's in a rule and in a group, whatever is in
// it: nobody else's pair is refused for it. One lab.yaml would take is never
// said not to be a login, never refuses the run and is never "no device".
func TestALoginInLabYAMLIsThatUsers(t *testing.T) {
	const guest = "alice_example.org#ext#@example.com"
	lab := func(login string) model.Tailnet {
		l := nameLab()
		for i := range l.Users {
			if l.Users[i].Login == "alice@example.com" {
				l.Users[i].Login = login
			}
		}
		for i := range l.Devices {
			if l.Devices[i].User == "alice@example.com" {
				l.Devices[i].User = login
			}
		}
		return l
	}
	laptop, bobs := Pair{From: "laptop", To: "server"}, Pair{From: "bobs-laptop", To: "server"}
	for _, e := range bothEngines {
		for _, c := range []struct {
			login, name string
			pair        Pair
			refused     string
		}{
			{guest, guest, laptop, ""},
			{guest, guest, bobs, ""},
			{"\u00e5sa@example.com", "\u00e5sa@example.com", laptop, ""},
			{"\u00e5sa@example.com", "\u00e5sa@example.com", bobs, ""},
			{guest, "alice_example.org#EXT#@example.com", laptop, "it differs only in case from " + guest},
			{guest, "alice_example.org#EXT#@example.com", bobs, ""},
			// Nobody's in lab.yaml, so it could be anybody.
			{guest, "carol#ext#@example.com", laptop, "If it's one person's login, list it under users:"},
			{guest, "carol#ext#@example.com", bobs, "If it's one person's login, list it under users:"},
			// Read as something else, it could name others too.
			{"*@example.com", "*@example.com", laptop, "part of it could be read as something other than a login"},
			{"*@example.com", "*@example.com", bobs, "part of it could be read as something other than a login"},
			{"alice@example.com:80", "alice@example.com:80", laptop, "part of it could be read as something other than a login"},
			{"alice@example.com.", "alice@example.com.", bobs, "part of it could be read as something other than a login"},
			{"\u00a0alice@example.com", "\u00a0alice@example.com", bobs, "part of it could be read as something other than a login"},
		} {
			for how, src := range map[string]string{
				"a rule":  fmt.Sprintf(`"grants": [{"src": [%q], "dst": ["tag:prod"], "ip": ["*"]}]`, c.name),
				"a group": fmt.Sprintf(`"groups": {"group:eng": [%q]}, "grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["*"]}]`, c.name),
			} {
				n, run := onEngine(t, e, lab(c.login), `{"tagOwners": {"tag:prod": [], "tag:db": []}, `+src+"}", c.pair)
				all := strings.Join(n.Refused, "; ")
				if run || (all == "") != (c.refused == "") || !strings.Contains(all, c.refused) || n.OpenProvable != (c.refused == "") || strings.Contains(all, "isn't a login") {
					t.Errorf("%q in %s, %s on %s: run refused %v, %q, want %q", c.name, how, c.pair.From, e, run, all, c.refused)
				}
			}
		}
	}
}

// autogroup:self is the source's own devices, in every kind of rule: not another
// user's, and not a tagged one, whoever added it. Read as any user's, a proven
// deny between two people would be UNKNOWN; and two logins that differ only in
// case may be one person's, so nothing between them is proven (0072).
func TestSelfIsTheSourcesOwnDevices(t *testing.T) {
	lab := model.Tailnet{
		Users: []model.User{
			{Login: "alice@example.com", Roles: []string{"admin"}}, {Login: "Alice@example.com", Roles: []string{"member"}},
			{Login: "bob@example.com", Roles: []string{"it-admin"}},
		},
		Devices: []model.Device{
			{Name: "desk", User: "alice@example.com", SSH: true},
			{Name: "kiosk", User: "alice@example.com", Tags: []string{"tag:kiosk"}, SSH: true}, // she added it
			{Name: "laptop", User: "alice@example.com", SSH: true},
			{Name: "phone", User: "bob@example.com", SSH: true},
			{Name: "server", Tags: []string{"tag:prod"}, SSH: true},
			{Name: "studio", User: "bob@example.com", SSH: true},
			{Name: "tablet", User: "Alice@example.com", SSH: true},
		},
	}
	const (
		alices = "desk>laptop laptop>desk"
		bobs   = " phone>studio studio>phone"
		case1  = "desk>tablet laptop>tablet"
		case2  = " tablet>desk tablet>laptop"
		server = " desk>server laptop>server phone>server studio>server tablet>server"
	)
	kinds := map[string]string{
		"a grant":     `"grants": [{"src": [%s], "dst": [%s], "ip": ["*"]}]`,
		"an ACL":      `"acls": [{"action": "accept", "src": [%s], "dst": [%s]}]`,
		"an ssh rule": `"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}], "ssh": [{"action": "accept", "src": [%s], "dst": [%s], "users": ["root"]}]`,
	}
	for name, c := range map[string]struct {
		src, dst string
		// named are the pairs the rule is about, and unclear those nobody can tell.
		named, unclear string
		only           string // the one kind of rule that may have it, or "" for all
	}{
		"every member":             {`"autogroup:member"`, `"autogroup:self"`, alices + bobs, case1 + case2, ""},
		"everybody":                {`"*"`, `"autogroup:self"`, alices + bobs, case1 + case2, "an ACL"},
		"alice":                    {`"alice@example.com"`, `"autogroup:self"`, alices, case1 + case2, ""},
		"bob":                      {`"bob@example.com"`, `"autogroup:self"`, bobs, "", ""},
		"a group of both":          {`"group:both"`, `"autogroup:self"`, alices + bobs, case1 + case2, ""},
		"a role":                   {`"autogroup:admin"`, `"autogroup:self"`, alices, case1, ""}, // lab.yaml says Alice@ is no admin
		"another role":             {`"autogroup:it-admin"`, `"autogroup:self"`, bobs, "", ""},
		"another entry counts too": {`"autogroup:member"`, `"autogroup:self", "tag:prod"`, alices + bobs + server, case1 + case2, ""},
		"in the other order":       {`"autogroup:member"`, `"tag:prod", "autogroup:self"`, alices + bobs + server, case1 + case2, ""},
	} {
		for kind, form := range kinds {
			if c.only != "" && c.only != kind {
				continue
			}
			dst, tst := c.dst, Test{Port: 80}
			switch kind {
			case "an ACL":
				dst = strings.ReplaceAll(dst, `"autogroup:self"`, `"autogroup:self:*"`)
				dst = strings.ReplaceAll(dst, `"tag:prod"`, `"tag:prod:*"`)
			case "an ssh rule":
				tst = Test{Port: 22, SSH: "root"}
			}
			f, err := policy.Parse([]byte(`{"groups": {"group:both": ["alice@example.com", "bob@example.com"]}, "tagOwners": {"tag:kiosk": [], "tag:prod": []}, ` + fmt.Sprintf(form, c.src, dst) + `}`))
			if err != nil {
				t.Fatal(err)
			}
			lab.Policy = f
			low, err := headscale.Lower(lab)
			if err != nil || low.Refused() || len(low.Changes) != 0 {
				t.Fatalf("%s, %s: %v %v %+v", name, kind, err, low.Err(), low.Changes)
			}
			pl := NewPlanner(lab, headscale.New(headscale.Config{}).Capabilities(), low)
			for _, from := range lab.Devices {
				for _, to := range lab.Devices {
					if from.Name == to.Name {
						continue
					}
					at := from.Name + ">" + to.Name
					named, unclear := slices.Contains(strings.Fields(c.named), at), slices.Contains(strings.Fields(c.unclear), at)
					n := pl.Needs(tst, Pair{From: from.Name, To: to.Name})
					if got := slices.Contains(n.All, engine.AutogroupMember); got != (named || unclear) {
						t.Errorf("%s, %s: %s is named: %v, want %v", name, kind, at, got, named || unclear)
					}
					if got := len(n.SSHRules) > 0; got != (kind == "an ssh rule" && (named || unclear)) {
						t.Errorf("%s, %s: the rules that let %s in are %q", name, kind, at, n.SSHRules)
					}
					if len(n.Refused) > 0 != unclear || n.OpenProvable == unclear {
						t.Errorf("%s, %s: %s is refused for %q, want it unclear: %v", name, kind, at, n.Refused, unclear)
					}
					if unclear && (n.Cause() != CauseUnclearName || !strings.Contains(n.Refused[0], "differs only in case from")) {
						t.Errorf("%s, %s: %s: %q", name, kind, at, n.Refused)
					}
				}
			}
		}
	}
}
