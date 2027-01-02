package suite

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// headscale's copy has no route approvers (0069), so no lab says that one is
// broken. The warning does, with its line and the fix, and never of a form that
// Tailscale's docs give.
func TestApproverWarnings(t *testing.T) {
	const (
		cant  = "10.20.0.0/24, and tailsuite can't tell whom that names: "
		noTag = "10.20.0.0/24, and tagOwners doesn't define that tag, so no device can have it. Define it there, or fix its spelling"
		noFit = cant + "Tailscale's docs give an approver as a login, a group, an autogroup or a tag, and it can't be read as any of them. Write one of those"
		only  = ", and Tailscale's docs give only prefixes there. Write "
	)
	approver := func(id string) string { return `"10.20.0.0/24": [` + id + `]` }
	for routes, want := range map[string][]string{
		// The review's four, which headscale 0.29.6 rejects.
		approver(`"tag:typo"`):         {"tag:typo for " + noTag},
		approver(`"group:nobody"`):     {"group:nobody for " + cant + "the policy doesn't define it, so tailsuite can't tell who is in it. Define it in groups, or name the people"},
		`"10.20.0.15": ["tag:router"]`: {"10.20.0.15, which is an address without a prefix length" + only + "10.20.0.15/32"},
		`"office": ["tag:router"]`:     {"office, which isn't an address range. Write one, such as 10.20.0.0/24"},

		// Other ranges.
		`"10.20.0.0-10.20.0.255": ["tag:router"]`:   {"10.20.0.0-10.20.0.255, which is a range by its first and last address" + only + "one, such as 10.20.0.0/24"},
		`"fd00:20::1-fd00:20::20": ["tag:router"]`:  {"fd00:20::1-fd00:20::20, which is a range by its first and last address" + only + "one, such as 10.20.0.0/24"},
		`"10.20.0.5/24": ["tag:router"]`:            {"10.20.0.5/24, which doesn't begin with its range's first address. Write 10.20.0.0/24, or the range you mean"},
		`"fd00:20::5/64": ["tag:router"]`:           {"fd00:20::5/64, which doesn't begin with its range's first address. Write fd00:20::/64, or the range you mean"},
		`"fd00:20::5": ["tag:router"]`:              {"fd00:20::5, which is an address without a prefix length" + only + "fd00:20::5/128"},
		`"::ffff:10.20.0.0/120": ["tag:router"]`:    {"::ffff:10.20.0.0/120, which is an IPv4 range written as an IPv6 one. Write the IPv4 range"},
		`"*": ["tag:router"]`:                       {"*, which isn't an address range. Write one, such as 10.20.0.0/24"},
		`"": []`:                                    {`"", which isn't an address range. Write one, such as 10.20.0.0/24`},
		`"10.20.0.0/33": []`:                        {"10.20.0.0/33, which isn't an address range. Write one, such as 10.20.0.0/24"},
		`"10.20.0.0/24": ["tag:router"], "x": null`: {"x, which isn't an address range. Write one, such as 10.20.0.0/24", "null for x, where its approvers belong. Name them, or write [] for nobody"},

		// Other approvers. A name that can't be told is never said to be nobody's.
		approver(`"*"`):                      {"* for " + noFit},
		approver(`"100.64.0.10"`):            {"100.64.0.10 for " + noFit},
		approver(`"web"`):                    {"web for " + noFit}, // a host
		approver(`"tag:my router"`):          {`"tag:my router" for ` + noFit},
		approver(`"alice@"`):                 {"alice@ for " + noFit},
		approver(`"autogroup:amdin"`):        {"autogroup:amdin for " + noFit},
		approver(`"autogroup:self"`):         {"autogroup:self for " + noFit},
		approver(`"autogroup:danger-all"`):   {"autogroup:danger-all for " + noFit},
		approver(`"tag:Router"`):             {"tag:Router for " + cant + "it differs only in case from tag:router. Tailscale's docs say that Tailscale ignores the case of a tag, and no lab has shown that headscale does. Spell both the same way"},
		approver(`"group:unset"`):            {"group:unset for " + cant + "the policy doesn't define it, so tailsuite can't tell who is in it. Define it in groups, or name the people"},
		approver(`"group://partner/eng"`):    {"group://partner/eng for " + cant + "it's a group in another tailnet, and lab.yaml describes only this one. Name people or devices of this tailnet"},
		approver(`null`):                     {`"" for ` + cant + "the entry is empty or null, and Tailscale's docs give that no meaning. Name the devices, or remove it"},
		approver(`"tag:router", "tag:typo"`): {"tag:typo for " + noTag},
		`"office": ["tag:typo"]`:             {"office, which isn't an address range. Write one, such as 10.20.0.0/24", "tag:typo for office, and tagOwners doesn't define that tag, so no device can have it. Define it there, or fix its spelling"},
		approver(`"tag:typo", "tag:other"`):  {"tag:typo for " + noTag, "tag:other for " + noTag},
		`"10.20.0.0/24": ["tag:typo"], ` + `"10.30.0.0/24": ["tag:router"]`: {"tag:typo for " + noTag},

		// What Tailscale's docs give. lab.yaml has none of these people, and says
		// nothing of their roles, which is no fault of the policy's.
		approver(`"tag:router"`):                              nil,
		approver(`"alice@example.com"`):                       nil,
		approver(`"carol@example.com"`):                       nil,
		approver(`"dan_ext#guest@example.com"`):               nil,
		approver(`"alice@github"`):                            nil,
		approver(`"user:*@example.com"`):                      nil,
		approver(`"group:eng"`):                               nil,
		approver(`"group:empty"`):                             nil,
		approver(`"group:sec team@example.com"`):              nil, // an identity provider's
		approver(`"autogroup:admin"`):                         nil,
		approver(`"autogroup:network-admin"`):                 nil,
		approver(`"autogroup:owner"`):                         nil,
		approver(`"autogroup:member"`):                        nil,
		approver(`"autogroup:members"`):                       nil,
		approver(`"autogroup:tagged"`):                        nil,
		`"10.20.0.0/24": []`:                                  nil,
		`"fd00:20::/64": ["tag:router"]`:                      nil,
		`"10.20.0.15/32": ["tag:router"]`:                     nil,
		`"0.0.0.0/0": ["tag:router"], "::/0": ["tag:router"]`: nil,
		``: nil,
	} {
		f, err := policy.Parse([]byte(`{
	"tagOwners": {"tag:router": []}, "hosts": {"web": "100.64.0.10", "office": "10.20.0.0/24"},
	"groups": {"group:eng": ["erin@example.com"], "group:empty": [], "group:unset": null},
	"autoApprovers": {"routes": {
		` + routes + `
	}}
}`))
		if err != nil {
			t.Fatal(err)
		}
		for i, w := range want {
			want[i] = "policy.hujson, line 5: autoApprovers.routes has " + w
		}
		if got := NewResolver(model.Tailnet{Policy: f}).ApproverWarnings(); !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", routes, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	if got := NewResolver(model.Tailnet{}).ApproverWarnings(); got != nil {
		t.Errorf("no policy: %q", got)
	}
}

// Each warning has its own entry's line, in the file's own spelling, and none when
// a key that's written twice hides which place it is. tagOwners written twice
// can't say that a tag isn't defined.
func TestApproverWarningsSayWhere(t *testing.T) {
	for src, want := range map[string][]string{
		"{\n\"AutoApprovers\": {\n\"Routes\": {\n// The office\n\"10.20.0.0/24\": [\n\"tag:router\",\n\"tag:typo\"],\n\"office\": []}},\n\"tagOwners\": {\"tag:router\": []}}": {
			"policy.hujson, line 7: autoApprovers.routes has tag:typo for 10.20.0.0/24, and tagOwners doesn't define",
			"policy.hujson, line 8: autoApprovers.routes has office, which isn't",
		},
		"{\"autoApprovers\": {\"routes\": {\"office\": [], \"office\": []}}}":                                                                {"policy.hujson: autoApprovers.routes has office, which isn't"},
		"{\"autoApprovers\": {\"routes\": {\"10.20.0.0/24\": [\"tag:x\"]}}, \"tagOwners\": {\"tag:x\": []}, \"TagOwners\": {\"tag:y\": []}}": {"policy.hujson, line 1: autoApprovers.routes has tag:x for 10.20.0.0/24, and tailsuite can't tell whom that names: the policy's tagOwners section has a key written twice"},
	} {
		f, err := policy.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := NewResolver(model.Tailnet{Policy: f}).ApproverWarnings(); !slices.EqualFunc(got, want, strings.HasPrefix) {
			t.Errorf("%s:\n%s\nwant\n%s", src, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// Approves reads a range as the warning does: one with no prefix length can't be
// told, and one elsewhere is still no approver of this route.
func TestApprovesABareAddress(t *testing.T) {
	d := model.Device{Name: "tagged", Tags: []string{"tag:router"}}
	f, err := policy.Parse([]byte(`{"autoApprovers": {"routes": {"10.20.0.15": ["tag:router"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f, Devices: []model.Device{d}})
	if who, why := r.Approves(d, netip.MustParsePrefix("10.20.0.15/32")); who != MayName || !strings.HasPrefix(why, "10.20.0.15 is an address without a prefix length") {
		t.Errorf("the address: %v, %q", who, why)
	}
	if who, why := r.Approves(d, netip.MustParsePrefix("10.20.0.16/32")); who != NamesNot || why != "" {
		t.Errorf("its neighbour: %v, %q", who, why)
	}
}

// An exit node's approvers are read as a route's are, one list for them all.
func TestExitApproverWarnings(t *testing.T) {
	for list, want := range map[string][]string{
		`"tag:exit", "alice@example.com", "group:eng", "autogroup:admin", "autogroup:member"`: nil,
		``: nil,
		`"tag:exit",
		"tag:typo"`: {"policy.hujson, line 4: autoApprovers.exitNode has tag:typo, and tagOwners doesn't define that tag"},
		`"tag:Exit"`:     {"policy.hujson, line 3: autoApprovers.exitNode has tag:Exit, and tailsuite can't tell whom that names: it differs only in case from tag:exit"},
		`"group:nobody"`: {"policy.hujson, line 3: autoApprovers.exitNode has group:nobody, and tailsuite can't tell whom that names: the policy doesn't define it"},
		`"*"`:            {"policy.hujson, line 3: autoApprovers.exitNode has *, and tailsuite can't tell whom that names: Tailscale's docs give an approver as"},
		`null`:           {`policy.hujson, line 3: autoApprovers.exitNode has "", and tailsuite can't tell whom that names: the entry is empty or null`},
	} {
		f, err := policy.Parse([]byte(`{
	"tagOwners": {"tag:exit": []}, "groups": {"group:eng": ["erin@example.com"]}, "autoApprovers": {"exitNode": [
		` + list + `
	]}
}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := NewResolver(model.Tailnet{Policy: f}).ApproverWarnings(); !slices.EqualFunc(got, want, strings.HasPrefix) {
			t.Errorf("%s:\n%s\nwant\n%s", list, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	// The whole list as null: ApprovesExit can't tell whom it names, so it's said here.
	for list, want := range map[string][]string{"null": {"policy.hujson, line 1: autoApprovers.exitNode has null, where its approvers belong. Name them, or write [] for nobody"}, "[]": nil} {
		f, err := policy.Parse([]byte(`{"autoApprovers": {"exitNode": ` + list + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := NewResolver(model.Tailnet{Policy: f}).ApproverWarnings(); !slices.Equal(got, want) {
			t.Errorf("exitNode as %s: %q, want %q", list, got, want)
		}
	}
}

// A route that lab.yaml advertises and tofu/ doesn't list may be on in production
// when an approver names its device (#44). Each row of the decision is here: what
// approves, what doesn't, and what nobody can tell, which is never said to approve.
func TestApprovedButNotListed(t *testing.T) {
	const (
		list = "tofu/tailnet.auto.tfvars doesn't list "
		fix  = "tailsuite goes by that list, not by approvers. If it should be on in production, add "
		keep = "'s routes there, with every other route it should keep: once a device has a list, OpenTofu's next apply turns off what isn't in it"
		no   = ". If not, change autoApprovers so that nothing there approves it for "
		off  = ", and check in production that it's off: that change alone may not turn it off"
		cant = ", and tailsuite can't tell whether the policy's autoApprovers let Tailscale turn on "
	)
	has := func(device, line, by string) string {
		return "policy.hujson, line " + line + ": autoApprovers.routes has " + by + ", so Tailscale may turn on " + device + "'s 10.20.0.0/24 without anyone approving it, and " +
			list + "10.20.0.0/24 for " + device + ". " + fix + `"10.20.0.0/24" to ` + device + keep + no + device + off
	}
	unclear := func(device, why string) string {
		return list + "10.20.0.0/24 for " + device + cant + device + "'s 10.20.0.0/24 without anyone approving it. " + fix + `"10.20.0.0/24" to ` + device + keep + ". Why it can't tell: " + why
	}
	exit := func(by string) string {
		return "policy.hujson, line 5: autoApprovers.exitNode has " + by + ", so Tailscale may turn on tagged as an exit node without anyone approving it, and " +
			list + "0.0.0.0/0 or ::/0 for tagged. " + fix + `"0.0.0.0/0" and "::/0" to tagged` + keep + no + "tagged" + off
	}
	half := func(route string) string {
		return "policy.hujson, line 5: autoApprovers.exitNode has tag:router, so Tailscale may turn on tagged's " + route + " without anyone approving it, and " +
			list + route + " for tagged. " + fix + `"` + route + `" to tagged` + keep
	}
	exitUnclear := func(why string) string {
		return list + "0.0.0.0/0 or ::/0 for tagged" + cant + "tagged as an exit node without anyone approving it. " + fix + `"0.0.0.0/0" and "::/0" to tagged` + keep + ". Why it can't tell: " + why
	}
	const notSaid = " for 0.0.0.0/0, and Tailscale's docs don't say whether that approves an exit node"
	prefixes := func(in ...string) (out []netip.Prefix) {
		for _, p := range in {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	route := func(name, user string, tags ...string) model.Device {
		return model.Device{Name: name, User: user, Tags: tags, Routes: model.Routes{Advertised: prefixes("10.20.0.0/24")}}
	}
	tagged, alices, bobs := route("tagged", "", "tag:router"), route("alices", "alice@example.com"), route("bobs", "bob@example.com")
	listing := func(d model.Device, routes ...string) model.Device {
		d.Routes.Enabled = prefixes(routes...)
		return d
	}
	exitNode := func(routes ...string) model.Device {
		return model.Device{Name: "tagged", Tags: []string{"tag:router"}, ExitNode: true, Routes: model.Routes{Enabled: prefixes(routes...)}}
	}
	const wide = `"routes": {"10.20.0.0/16": [`
	for _, c := range []struct {
		name, approvers string // on line 5
		d               model.Device
		want            string // one warning, or none
	}{
		{"a tag it has", wide + `"tag:router"]}`, tagged, has("tagged", "5", "tag:router for 10.20.0.0/16")},
		{"its user's login", wide + `"alice@example.com"]}`, alices, has("alices", "5", "alice@example.com for 10.20.0.0/16")},
		{"a group with its user", wide + `"group:eng"]}`, alices, has("alices", "5", "group:eng for 10.20.0.0/16")},
		{"every member", wide + `"autogroup:member"]}`, alices, has("alices", "5", "autogroup:member for 10.20.0.0/16")},
		{"every tagged device", wide + `"autogroup:tagged"]}`, tagged, has("tagged", "5", "autogroup:tagged for 10.20.0.0/16")},
		{"a role its user has", wide + `"autogroup:admin"]}`, alices, has("alices", "5", "autogroup:admin for 10.20.0.0/16")},
		{"exactly its range", `"routes": {"10.20.0.0/24": ["tag:router"]}`, tagged, has("tagged", "5", "tag:router for 10.20.0.0/24")},
		{"the second of two, on a line of its own", "\"routes\": {\"10.20.0.0/24\": [\"tag:other\",\n\"tag:router\"]}", tagged, has("tagged", "6", "tag:router for 10.20.0.0/24")},
		{"one that's unclear, then one that names it", wide + `"group:nobody", "tag:router"]}`, tagged, has("tagged", "5", "tag:router for 10.20.0.0/16")},
		{"two ranges that cover it", `"routes": {"10.0.0.0/8": ["tag:router"], "10.20.0.0/24": ["tag:router"]}`, tagged, has("tagged", "5", "tag:router for 10.0.0.0/8")},
		{"keys in another case", `"Routes": {"10.20.0.0/16": ["tag:router"]}`, tagged, has("tagged", "5", "tag:router for 10.20.0.0/16")},
		{"a wider range is listed", wide + `"tag:router"]}`, listing(tagged, "10.20.0.0/16"), has("tagged", "5", "tag:router for 10.20.0.0/16")},
		{"a narrower one is", wide + `"tag:router"]}`, listing(tagged, "10.20.0.0/28"), has("tagged", "5", "tag:router for 10.20.0.0/16")},

		{"listed", wide + `"tag:router"]}`, listing(tagged, "10.20.0.0/24"), ""},
		{"not advertised", wide + `"tag:router"]}`, model.Device{Name: "tagged", Tags: []string{"tag:router"}}, ""},
		{"another tag", wide + `"tag:other"]}`, tagged, ""},
		{"another login", wide + `"alice@example.com"]}`, bobs, ""},
		{"a group without its user", wide + `"group:eng"]}`, bobs, ""},
		{"a role its user hasn't", wide + `"autogroup:network-admin"]}`, alices, ""},
		{"a login, for a tagged device", wide + `"alice@example.com", "group:eng", "autogroup:member"]}`, route("tagged", "alice@example.com", "tag:router"), ""},
		{"no approver", wide + `]}`, tagged, ""},
		{"no autoApprovers", ``, tagged, ""},
		{"a narrower range", `"routes": {"10.20.0.0/28": ["tag:router"]}`, tagged, ""},
		{"another range", `"routes": {"10.30.0.0/16": ["tag:router"]}`, tagged, ""},
		{"an exit node's approver, for a route", `"exitNode": ["tag:router"]`, tagged, ""},

		{"a role lab.yaml doesn't give", wide + `"autogroup:admin"]}`, bobs, unclear("bobs", "10.20.0.0/16 has autogroup:admin: lab.yaml lists no roles for bob@example.com. List them under users:")},
		{"a synced group", wide + `"group:eng@example.com"]}`, alices, "10.20.0.0/16 has group:eng@example.com: "},
		{"an undefined group", wide + `"group:nobody"]}`, alices, "10.20.0.0/16 has group:nobody: "},
		{"everyone at a domain", wide + `"user:*@example.com"]}`, alices, "10.20.0.0/16 has user:*@example.com: "},
		{"its tag in another case", wide + `"tag:Router"]}`, tagged, "10.20.0.0/16 has tag:Router: "},
		{"its user's login in another case", wide + `"Alice@example.com"]}`, alices, "10.20.0.0/16 has Alice@example.com: "},
		{"a host", wide + `"web"]}`, tagged, "10.20.0.0/16 has web: "},
		{"an address", wide + `"100.64.0.10"]}`, tagged, "10.20.0.0/16 has 100.64.0.10: "},
		{"everything", wide + `"*"]}`, tagged, "10.20.0.0/16 has *: "},
		{"an IP set", wide + `"ipset:x"]}`, tagged, "10.20.0.0/16 has ipset:x: "},
		{"null as an approver", wide + `null]}`, tagged, `10.20.0.0/16 has "": `},
		{"null as the list", `"routes": {"10.20.0.0/16": null}`, tagged, "10.20.0.0/16 has null where its approvers belong"},
		{"a key written twice", `"routes": {"10.20.0.0/16": ["tag:router"], "10.20.0.0/16": ["tag:router"]}`, tagged, "the section has a key written twice, or one tailsuite doesn't know"},
		{"a range that begins elsewhere", `"routes": {"10.20.0.5/24": ["tag:router"]}`, tagged, "10.20.0.5/24 doesn't begin with its range's first address"},
		{"a first-last range", `"routes": {"10.20.0.0-10.20.0.255": ["tag:router"]}`, tagged, "10.20.0.0-10.20.0.255 is a range by its first and last address"},
		{"a host as the range", `"routes": {"web": ["tag:router"]}`, tagged, "web isn't an address range"},
		{"a bare address", `"routes": {"10.20.0.5": ["tag:router"]}`, tagged, ""}, // it can't cover the route

		{"an exit node", `"exitNode": ["tag:other", "tag:router"]`, exitNode(), exit("tag:router")},
		{"an exit node with only its IPv4 route", `"exitNode": ["tag:router"]`, exitNode("0.0.0.0/0"), half("::/0")},
		{"an exit node with only its IPv6 route", `"exitNode": ["tag:router"]`, exitNode("::/0"), half("0.0.0.0/0")},
		{"an exit node that's listed", `"exitNode": ["tag:router"]`, exitNode("0.0.0.0/0", "::/0"), ""},
		{"an exit node nobody approves", `"exitNode": ["tag:other"], "routes": {"10.0.0.0/8": ["tag:router"]}`, exitNode(), ""},
		{"an exit node by an unclear name", `"exitNode": ["group:nobody"]`, exitNode(), "exitNode has group:nobody: "},
		{"an exit node, null", `"exitNode": null`, exitNode(), exitUnclear("exitNode is null, where its approvers belong")},
		{"an exit node by the route", `"routes": {"0.0.0.0/0": ["tag:router"]}`, exitNode(), exitUnclear("autoApprovers.routes has tag:router" + notSaid)},
		{"an exit node by the route, unclear", `"routes": {"0.0.0.0/0": ["*"]}`, exitNode(), "in autoApprovers.routes, 0.0.0.0/0 has *: "},
		{"an exit node whose IPv4 route is listed, by the route", `"routes": {"0.0.0.0/0": ["tag:router"]}`, exitNode("0.0.0.0/0"), ""},
	} {
		section := ""
		if c.approvers != "" {
			section = `"AutoApprovers": {` + c.approvers + `}`
		}
		f, err := policy.Parse([]byte(`{
	"tagOwners": {"tag:router": [], "tag:other": []},
	"hosts": {"web": "100.64.0.10"},
	"groups": {"group:eng": ["alice@example.com"]},
	` + section + `
}`))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		r := NewResolver(model.Tailnet{Policy: f, Devices: []model.Device{c.d}, Users: []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}, {Login: "bob@example.com"}}})
		got := r.approvedUnlisted()
		switch {
		case c.want == "":
			if len(got) != 0 {
				t.Errorf("%s: %q, want no warning", c.name, got)
			}
		case len(got) != 1:
			t.Errorf("%s: %q, want one warning", c.name, got)
		case strings.HasPrefix(c.want, "policy.hujson") || strings.HasPrefix(c.want, list):
			if got[0] != c.want {
				t.Errorf("%s:\n%s\nwant\n%s", c.name, got[0], c.want)
			}
		default: // the reader's own reason, which its tests have whole
			if !strings.HasPrefix(got[0], list) || !strings.Contains(got[0], ". Why it can't tell: "+c.want) || strings.Contains(got[0], "may turn on") || strings.Contains(got[0], "If not") {
				t.Errorf("%s:\n%s\nwant a can't-tell, because %s", c.name, got[0], c.want)
			}
		}
		if all := r.ApproverWarnings(); !slices.Equal(all[len(all)-len(got):], got) {
			t.Errorf("%s: ApproverWarnings doesn't end with them: %q", c.name, all)
		}
	}
	if got := NewResolver(model.Tailnet{Devices: []model.Device{tagged}}).ApproverWarnings(); got != nil {
		t.Errorf("no policy: %q", got)
	}
}
