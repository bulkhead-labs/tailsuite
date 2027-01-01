package headscale

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/portforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// All policies here are synthetic.

func tailnet(t *testing.T, src string, users ...model.User) model.Tailnet {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return model.Tailnet{Policy: f, Users: users}
}

func lower(t *testing.T, src string, users ...model.User) engine.Lowering {
	t.Helper()
	l, err := Lower(tailnet(t, src, users...))
	if err != nil {
		t.Fatal(err)
	}
	if !l.Refused() {
		// The patch, applied to the user's file, is the copy.
		got, err := engine.ApplyPatch([]byte(src), l.Patch)
		if err != nil {
			t.Fatalf("patch doesn't apply: %v", err)
		}
		if string(got) != string(l.Policy) {
			t.Fatalf("patch gives\n%s\nnot\n%s", got, l.Policy)
		}
	}
	return l
}

// typed parses a lowered copy, for checking what it says.
func typed(t *testing.T, b []byte) policy.Policy {
	t.Helper()
	f, err := policy.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Unknown) > 0 {
		t.Fatalf("the copy has keys headscale won't take: %v", f.Unknown)
	}
	return f.Policy
}

func changes(l engine.Lowering) map[string]engine.Change {
	m := map[string]engine.Change{}
	for _, c := range l.Changes {
		m[c.Pointer] = c
	}
	return m
}

func TestLowerLeavesASimplePolicyAlone(t *testing.T) {
	src := `// Synthetic. A small startup's first segmented policy.
{
	"groups": {"group:eng": ["alice@example.com"]},
	"tagOwners": {"tag:prod": ["group:eng"], "tag:db": ["group:eng"]},
	"grants": [
		// Engineers reach the web tier over HTTP.
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
	],
}`
	l := lower(t, src)
	if l.Refused() || len(l.Patch) != 0 || len(l.Changes) != 0 || len(l.Rewrites) != 0 {
		t.Fatalf("got %+v", l)
	}
	if string(l.Policy) != src {
		t.Fatal("the copy differs from the file")
	}
}

// Research 0005's third policy, without defaultSrcPosture (which refuses
// the whole run; tested below). headscale 0.29.5 rejected six of its
// features, one at a time.
const everything = `// Synthetic. The features a lab has to treat carefully, in one file.
{
	"groups": {
		"group:eng": ["alice@example.com", "dave@example.com"],
	},
	"tagOwners": {
		"tag:prod":     ["autogroup:admin"],
		"tag:router":   ["autogroup:admin"],
		"tag:exit":     ["autogroup:admin"],
		"tag:recorder": ["autogroup:admin"],
	},
	"postures": {
		"posture:stableMac": ["node:os == 'macos'", "node:tsReleaseTrack == 'stable'"],
	},
	"ipsets": {
		"ipset:office": ["add 192.0.2.0/24", "remove 192.0.2.10"],
	},
	"hosts": {"printers": "10.20.0.10-10.20.0.20", "office": "10.20.0.0/24"},
	"grants": [
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:443"], "srcPosture": ["posture:stableMac"]},
		// The office LAN, only through the office router.
		{"src": ["group:eng"], "dst": ["ipset:office"], "ip": ["*"], "via": ["tag:router"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:internet"], "ip": ["*"]},
		// Ranges written as their first and last address.
		{"src": ["group:eng"], "dst": ["office", "10.20.0.30-10.20.0.40"], "ip": ["*"]},
		{"src": ["group:eng"], "dst": ["printers"], "ip": ["tcp:9100"]},
	],
	"ssh": [
		{
			"action":      "check",
			"src":         ["group:eng"],
			"dst":         ["tag:prod"],
			"users":       ["autogroup:nonroot"],
			"checkPeriod": "12h",
			"recorder":        ["tag:recorder"],
			"enforceRecorder": true,
		},
	],
	"sshTests": [
		{"src": "alice@example.com", "dst": ["tag:prod"], "check": ["ubuntu"], "deny": ["root"]},
	],
	"nodeAttrs": [
		{"target": ["tag:prod"], "attr": ["funnel"]},
	],
	"autoApprovers": {
		"routes":   {"192.0.2.0/24": ["tag:router"], "10.20.0.0-10.20.0.255": ["tag:router"]},
		"exitNode": ["tag:exit"],
	},
	"attrConfig": {
		"custom:team": {"type": "string", "broadcastToPeers": ["dave@example.com"]},
	},
}`

func TestLowerEverything(t *testing.T) {
	l := lower(t, everything)
	if l.Refused() {
		t.Fatalf("refused: %v", l.Err())
	}
	p := typed(t, l.Policy)

	// Removed: what headscale has no section for.
	if p.Postures != nil || p.IPSets != nil || p.NodeAttrs != nil || p.AttrConfig != nil || p.SSHTests != nil {
		t.Errorf("sections left in: %+v", p)
	}
	// The ipset rule and the two with a first-last range go; the others stay,
	// the first without its condition.
	if len(p.Grants) != 3 {
		t.Fatalf("%d grants, want 3", len(p.Grants))
	}
	if p.Grants[0].SrcPosture != nil || !slices.Equal(p.Grants[0].Dst, []string{"tag:prod"}) {
		t.Errorf("first grant: %+v", p.Grants[0])
	}
	if len(p.Hosts) != 1 || p.Hosts["office"] == "" {
		t.Errorf("hosts %v", p.Hosts)
	}
	if p.SSH[0].Recorder != nil || p.SSH[0].EnforceRecorder {
		t.Errorf("SSH rule keeps recording: %+v", p.SSH[0])
	}
	// Role autogroups as tag owners: the lab's admin.
	for tag, owners := range p.TagOwners {
		if !slices.Equal(owners, []string{LabAdmin}) {
			t.Errorf("%s owners %v", tag, owners)
		}
	}
	// Every comment survives, except those inside what was removed.
	if strings.Contains(string(l.Policy), "// The office LAN") {
		t.Error("the removed rule's comment is still there")
	}
	for _, c := range []string{"// Synthetic."} {
		if !strings.Contains(string(l.Policy), c) {
			t.Errorf("comment %q lost", c)
		}
	}

	ch := changes(l)
	want := map[string]engine.Capability{
		"/grants/1":            engine.IPSets,
		"/grants/4":            engine.SubnetRoutes,
		"/grants/5":            engine.SubnetRoutes,
		"/grants/0/srcPosture": engine.Posture,
		"/ssh/0/recorder":      engine.SSHRecording,
		"/postures":            engine.Posture,
		"/ipsets":              engine.IPSets,
		"/nodeAttrs/0":         engine.Funnel,
		"/attrConfig":          engine.AttrConfig,
		"/sshTests":            engine.PolicyTests,

		"/ssh/0/enforceRecorder": engine.SSHRecording,
	}
	for ptr, c := range want {
		if ch[ptr].Capability != c {
			t.Errorf("%s: change %+v, want %s", ptr, ch[ptr], c)
		}
	}
	// A rule's change names its identities, so its tests are REFUSED.
	if g := ch["/grants/1"]; !slices.Equal(g.Src, []string{"group:eng"}) || !slices.Equal(g.Dst, []string{"ipset:office"}) {
		t.Errorf("ipset rule's scope: %+v", g)
	}
	// Removals that aren't about a rule name the devices they touch.
	if !slices.Equal(ch["/nodeAttrs/0"].Targets, []string{"tag:prod"}) || !slices.Equal(ch["/attrConfig"].Targets, []string{"dave@example.com"}) {
		t.Errorf("targets: %+v, %+v", ch["/nodeAttrs/0"], ch["/attrConfig"])
	}
	// The policy's own tests touch nothing: tailsuite runs them.
	if c := ch["/sshTests"]; c.Src != nil || c.Dst != nil || c.Targets != nil {
		t.Errorf("sshTests touch %+v", c)
	}
}

func TestLowerRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"default posture": `{"postures": {"posture:a": ["node:os == 'linux'"]}, "defaultSrcPosture": ["posture:a"], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"unknown key":     `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "newThing": true}]}`,
		"duplicate key":   `{"grants": [], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"IPv4 disabled":   `{"disableIPv4": true, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"no rules left":   `{"ipsets": {"ipset:a": ["add 192.0.2.0/24"]}, "grants": [{"src": ["*"], "dst": ["ipset:a"], "ip": ["*"]}]}`,
		"users and src":   `{"acls": [{"action": "accept", "src": ["*"], "users": ["*"], "dst": ["*:*"]}]}`,
		// headscale reads null as absent (allow-all); the marker would
		// make the lab deny everything.
		"null acls":          `{"acls": null}`,
		"null grants":        `{"grants": null, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`,
		"null tagOwners":     `{"tagOwners": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"null hosts":         `{"hosts": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"null ssh":           `{"ssh": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"null tests":         `{"tests": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		"null autoApprovers": `{"autoApprovers": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		// The wait couldn't tell this rule from the marker.
		"marker address": `{"hosts": {"doc": "192.0.2.77"}, "grants": [{"src": ["doc"], "dst": ["*"], "ip": ["*"]}]}`,
		"marker as /32":  `{"grants": [{"src": ["192.0.2.77/32"], "dst": ["*"], "ip": ["*"]}]}`,
		// headscale trims the spaces, and then it's the marker's too.
		"marker with a space":             `{"grants": [{"src": [" 192.0.2.77"], "dst": ["*"], "ip": ["*"]}]}`,
		"marker's host, spaced":           `{"hosts": {"doc": "192.0.2.77/32 "}, "grants": [{"src": ["doc"], "dst": ["*"], "ip": ["*"]}]}`,
		"a space, then the host":          `{"hosts": {"doc": "192.0.2.77"}, "grants": [{"src": [" doc"], "dst": ["*"], "ip": ["*"]}]}`,
		"an ACL's, in the older spelling": `{"hosts": {"doc": "192.0.2.77"}, "acls": [{"action": "accept", "users": ["doc "], "ports": ["*:*"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			l := lower(t, src)
			if !l.Refused() || l.Policy != nil {
				t.Fatalf("not refused: %+v", l)
			}
			for _, r := range l.Refusals {
				if r.Engine != Name || r.Reason == "" {
					t.Errorf("refusal %+v", r)
				}
			}
		})
	}
}

func TestLowerRoleAutogroupsInRules(t *testing.T) {
	const src = `{
	"grants": [
		{"src": ["autogroup:admin"], "dst": ["tag:prod"], "ip": ["tcp:22"]},
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:443"]},
	],
	"acls": [
		{"action": "accept", "src": ["autogroup:it-admin"], "dst": ["tag:prod:80"]},
	],
}`
	alice := model.User{Login: "alice@example.com", Roles: []string{"admin"}}
	bob := model.User{Login: "bob@example.com", Roles: []string{"member"}}
	carol := model.User{Login: "carol@example.com", Roles: []string{"it-admin", "admin"}}

	t.Run("every user's roles listed", func(t *testing.T) {
		l := lower(t, src, alice, bob, carol)
		p := typed(t, l.Policy)
		if !slices.Equal(p.Grants[0].Src, []string{"alice@example.com", "carol@example.com"}) {
			t.Errorf("admins: %v", p.Grants[0].Src)
		}
		if !slices.Equal(p.ACLs[0].Dst, []string{"tag:prod:80"}) || !slices.Equal(p.ACLs[0].Src, []string{"carol@example.com"}) {
			t.Errorf("it-admins: %+v", p.ACLs[0])
		}
		if len(l.Changes) != 0 {
			t.Errorf("an exact lowering refused tests: %+v", l.Changes)
		}
		if len(l.Rewrites) != 2 || l.Rewrites[0].Pointer == "" {
			t.Errorf("rewrites %+v", l.Rewrites)
		}
	})
	t.Run("a user without roles", func(t *testing.T) {
		l := lower(t, src, alice, model.User{Login: "dave@example.com"})
		ch := changes(l)
		if ch["/grants/0"].Capability != engine.UnclearName || ch["/acls/0"].Capability != engine.UnclearName {
			t.Fatalf("changes %+v", l.Changes)
		}
		if p := typed(t, l.Policy); len(p.Grants) != 1 || len(p.ACLs) != 0 {
			t.Errorf("kept %+v", p)
		}
		if l.Refused() {
			t.Error("group:eng's rule is still there; the run shouldn't be refused")
		}
	})
	t.Run("an owner who isn't an admin", func(t *testing.T) {
		l := lower(t, src, alice, model.User{Login: "olga@example.com", Roles: []string{"owner"}}, carol)
		if changes(l)["/grants/0"].Capability != engine.UnclearName {
			t.Fatalf("autogroup:admin with an owner lowered: %+v", l.Rewrites)
		}
		// autogroup:it-admin isn't ambiguous.
		if p := typed(t, l.Policy); !slices.Equal(p.ACLs[0].Src, []string{"carol@example.com"}) {
			t.Errorf("it-admins %v", p.ACLs[0].Src)
		}
	})
	t.Run("a role no one holds", func(t *testing.T) {
		l := lower(t, src, bob)
		p := typed(t, l.Policy)
		if len(p.Grants) != 1 || len(p.ACLs) != 0 {
			t.Fatalf("kept %+v", p)
		}
		if len(l.Changes) != 0 || l.Refused() {
			t.Errorf("a rule that matches no lab device was refused: %+v", l)
		}
	})
}

// The copy has no route approvers, in no form, and that touches no path: a route is
// on only when tofu/ lists it (0066). headscale would turn one back on by itself. The
// same goes for an exit node's, and headscale rejects a whole policy over some of the
// forms that Tailscale takes there, such as autogroup:member.
func TestLowerApprovers(t *testing.T) {
	l := lower(t, `{
	"autoApprovers": {"routes": {"10.20.0.0/24": ["autogroup:admin"], "10.30.0.0/24": ["tag:router"],
		"10.40.0.0-10.40.0.255": ["tag:router"], "100.64.0.10-100.64.0.20": ["tag:router"], "fd00:20::1-fd00:20::20": []}, "exitNode": ["autogroup:admin", "autogroup:member", "tag:router"]},
	"tagOwners": {"tag:router": []},
	"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
}`, model.User{Login: "alice@example.com"}) // her roles aren't listed
	if l.Refused() {
		t.Fatal(l.Refusals)
	}
	if len(l.Changes) != 0 {
		t.Errorf("changes %+v, and nobody's approval touches a path", l.Changes)
	}
	want := []engine.Rewrite{{Pointer: "/autoApprovers/routes", Now: "(removed)", Was: "10.20.0.0/24, 10.30.0.0/24, 10.40.0.0-10.40.0.255, 100.64.0.10-100.64.0.20, fd00:20::1-fd00:20::20",
		Reason: "the lab turns on the routes that tofu/ lists, and no others, so nobody approves one here"}, {Pointer: "/autoApprovers/exitNode", Now: "(removed)", Was: "autogroup:admin, autogroup:member, tag:router",
		Reason: "only tofu/ turns on an exit node in the lab, by listing 0.0.0.0/0 for it, so nobody approves one here"}}
	if !slices.Equal(l.Rewrites, want) {
		t.Errorf("rewrites %+v", l.Rewrites)
	}
	if p := typed(t, l.Policy); len(p.AutoApprovers.ExitNode) != 0 || len(p.AutoApprovers.Routes) != 0 {
		t.Errorf("the copy's approvers: %+v", p.AutoApprovers)
	}
}

// headscale rejects a policy with a grant to every address, so the copy leaves that
// grant out, and what it could touch is REFUSED. It takes the same in an ACL, or as a
// host, and those stay.
func TestLowerEveryAddress(t *testing.T) {
	for _, dst := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/0"} {
		l := lower(t, `{"grants": [{"src": ["alice@example.com"], "dst": ["tag:a", "`+dst+`"], "ip": ["tcp:443"]}, {"src": ["*"], "dst": ["autogroup:internet"], "ip": ["*"]}], "tagOwners": {"tag:a": []}}`)
		c := changes(l)["/grants/0"]
		if l.Refused() || len(l.Changes) != 1 || c.Kind != engine.Removed || c.Capability != engine.UnclearName || !strings.HasPrefix(c.Reason, "it names "+dst+", every address there is") ||
			!slices.Equal(c.Src, []string{"alice@example.com"}) || !slices.Equal(c.Dst, []string{"tag:a", dst}) {
			t.Errorf("%s: %v, %+v", dst, l.Err(), l.Changes)
		} else if p := typed(t, l.Policy); len(p.Grants) != 1 || p.Grants[0].Dst[0] != "autogroup:internet" {
			t.Errorf("%s: the copy has %+v", dst, p.Grants)
		}
		// With no rule left the lab would deny everything, which isn't the policy.
		if l := lower(t, `{"grants": [{"src": ["*"], "dst": ["`+dst+`"], "ip": ["*"]}]}`); !l.Refused() {
			t.Errorf("%s alone: %s", dst, l.Policy)
		}
	}
	for _, src := range []string{
		`{"acls": [{"action": "accept", "src": ["*"], "dst": ["0.0.0.0/0:*", "::/0:443"]}]}`,
		`{"hosts": {"all": "0.0.0.0/0"}, "grants": [{"src": ["0.0.0.0/0"], "dst": ["all"], "ip": ["*"]}]}`,
	} {
		if l := lower(t, src); l.Refused() || len(l.Changes) != 0 {
			t.Errorf("%s: %v, %+v", src, l.Err(), l.Changes)
		}
	}
}

func TestLowerAllRulesMatchNoLabDevice(t *testing.T) {
	// Every rule goes, exactly: the lab denies what production denies
	// among the lab's devices. "grants": [] is left, which denies all.
	l := lower(t, `{"grants": [{"src": ["autogroup:admin"], "dst": ["*"], "ip": ["*"]}]}`, model.User{Login: "bob@example.com", Roles: []string{"member"}})
	if l.Refused() {
		t.Fatalf("refused: %v", l.Err())
	}
	if p := typed(t, l.Policy); p.Grants == nil || len(p.Grants) != 0 {
		t.Errorf("grants %v", p.Grants)
	}
}

func TestLowerKeepsTheFilesSpelling(t *testing.T) {
	src := `{
	// Old-style keys and fields.
	"ACLs": [
		{"Action": "accept", "Users": ["autogroup:admin"], "Ports": ["tag:prod:22"]},
	],
	"TagOwners": {"tag:prod": ["autogroup:owner"]},
	"Tests": [{"src": "alice@example.com", "accept": ["tag:prod:22"]}],
}`
	l := lower(t, src, model.User{Login: "alice@example.com", Roles: []string{"admin"}})
	if l.Refused() {
		t.Fatalf("refused: %v", l.Err())
	}
	for _, op := range l.Patch {
		if strings.HasPrefix(op.Path, "/acls") || strings.HasPrefix(op.Path, "/tagOwners") || op.Path == "/tests" {
			t.Errorf("op %+v uses the typed copy's spelling", op)
		}
	}
	p := typed(t, l.Policy)
	if !slices.Equal(p.ACLs[0].Src, []string{"alice@example.com"}) || !slices.Equal(p.ACLs[0].Dst, []string{"tag:prod:22"}) || p.ACLs[0].Users != nil || p.ACLs[0].Ports != nil {
		t.Errorf("acl %+v", p.ACLs[0])
	}
	if p.Tests != nil {
		t.Error("tests kept")
	}
	if !strings.Contains(string(l.Policy), "// Old-style") {
		t.Error("comment lost")
	}
}

func TestLowerTailnetAddresses(t *testing.T) {
	l := lower(t, `{
	"hosts": {"db-host": "100.64.0.10", "lan": "198.51.100.0/24"},
	"grants": [
		{"src": ["100.64.0.0/10"], "dst": ["db-host"], "ip": ["tcp:5432"]},
		{"src": ["*"], "dst": ["lan"], "ip": ["*"]},
		{"src": ["100.64.0.1-100.64.0.9"], "dst": ["tag:prod"], "ip": ["*"]},
		{"src": ["fd7a:115c:a1e0::5"], "dst": ["tag:prod"], "ip": ["*"]},
	],
	"acls": [{"action": "accept", "src": ["*"], "dst": ["100.64.0.10:22"]}],
}`)
	ch := changes(l)
	for ptr, c := range map[string]engine.Capability{
		"/grants/0/dst/0": engine.PinnedIPv4,
		"/grants/3/src/0": engine.PinnedIPv6,
		"/acls/0/dst/0":   engine.PinnedIPv4,
	} {
		if ch[ptr].Kind != engine.Inexact || ch[ptr].Capability != c {
			t.Errorf("%s: %+v", ptr, ch[ptr])
		}
	}
	// The whole range, and addresses outside it, aren't devices'.
	for _, ptr := range []string{"/grants/0/src/0", "/grants/1/dst/0"} {
		if _, ok := ch[ptr]; ok {
			t.Errorf("%s marked inexact", ptr)
		}
	}
	// A rule naming an address in the range could touch any lab device:
	// headscale decides who holds it.
	if c := ch["/grants/0/dst/0"]; !slices.Equal(c.Dst, []string{"*"}) || !slices.Equal(c.Src, []string{"100.64.0.0/10"}) {
		t.Errorf("scope %+v", c)
	}
	// headscale rejects a policy over a range written as its ends.
	if c := ch["/grants/2"]; c.Kind != engine.Removed || c.Capability != engine.PinnedIPv4 {
		t.Errorf("a first-last range: %+v", c)
	}
	// Inexact places are kept.
	if p := typed(t, l.Policy); len(p.Grants) != 3 {
		t.Errorf("grants %d", len(p.Grants))
	}
}

func TestLowerKeepsRulesThatOnlyCoverTheMarker(t *testing.T) {
	// Every address, a wider source, a destination: none is the marker.
	for _, src := range []string{
		`{"hosts": {"all": "0.0.0.0/0"}, "grants": [{"src": ["*"], "dst": ["all"], "ip": ["*"]}]}`,
		`{"acls": [{"action": "accept", "src": ["*"], "dst": ["0.0.0.0/0:*", "192.0.2.0/24:22"]}]}`,
		`{"grants": [{"src": ["192.0.2.0/24"], "dst": ["*"], "ip": ["*"]}]}`,
	} {
		if l := lower(t, src); l.Refused() {
			t.Errorf("%s: %v", src, l.Err())
		}
	}
}

func TestLowerEmptyPostureListsAreExact(t *testing.T) {
	l := lower(t, `{"defaultSrcPosture": [], "tagOwners": {"tag:a": [], "tag:b": []}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": []}], "ssh": [{"action": "accept", "src": ["tag:a"], "dst": ["tag:b"], "users": ["root"], "srcPosture": []}]}`)
	if l.Refused() || len(l.Changes) != 0 || len(l.Rewrites) != 3 {
		t.Fatalf("refused %v changes %+v rewrites %+v", l.Err(), l.Changes, l.Rewrites)
	}
	if strings.Contains(string(l.Policy), "srcPosture") || strings.Contains(string(l.Policy), "defaultSrcPosture") {
		t.Errorf("%s", l.Policy)
	}
}

func TestLowerNotesIgnoredPins(t *testing.T) {
	tn := tailnet(t, `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	tn.Devices = []model.Device{{Name: "db", Tags: []string{"tag:db"}, IPv4: "100.64.0.10"}}
	l, err := Lower(tn)
	if err != nil || len(l.Notes) != 1 || !strings.Contains(l.Notes[0], "#67") {
		t.Fatalf("%+v %v", l.Notes, err)
	}
}

func TestLowerRemovesExactSettings(t *testing.T) {
	l := lower(t, `{"derpMap": {"Regions": {}}, "disableIPv4": false, "oneCGNATRoute": "mac-always", "randomizeClientPort": true, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	p := typed(t, l.Policy)
	if p.DERPMap != nil || p.OneCGNATRoute != "" || !p.RandomizeClientPort {
		t.Errorf("copy %+v", p)
	}
	if len(l.Changes) != 0 || len(l.Rewrites) != 3 {
		t.Errorf("changes %+v rewrites %+v", l.Changes, l.Rewrites)
	}
}

func TestLowerPatchIsRFC6902(t *testing.T) {
	l := lower(t, everything)
	b, err := json.Marshal(l.Patch)
	if err != nil {
		t.Fatal(err)
	}
	var ops []map[string]any
	if err := json.Unmarshal(b, &ops); err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		switch op["op"] {
		case "add", "remove", "replace", "move":
		default:
			t.Errorf("op %v", op)
		}
		if op["note"] == "" {
			t.Errorf("op without a note %v", op)
		}
	}
}

func TestStripPortMatchesThePolicyPackage(t *testing.T) {
	// References come from the policy package; the lowering strips ports
	// the same way to match them.
	src := `{"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:prod:443", "alice@example.com:*", "[fd7a:115c:a1e0::1]:22", "192.0.2.0/24:80-90", "host-a:22", "fd7a:115c:a1e0::2"]}], "hosts": {"host-a": "192.0.2.1"}}`
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, r := range f.References() {
		if r.Role == "dst" {
			want = append(want, r.Value)
		}
	}
	var got []string
	for _, v := range f.Policy.ACLs[0].Dst {
		got = append(got, stripPort(v))
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Every form the docs give reaches the engine as it's written. Only the
// legacy names move (0055).
func TestLowerLeavesPortFormsAlone(t *testing.T) {
	for _, c := range portforms.Cases() {
		src := string(portforms.Policy([]portforms.Case{c}))
		l := lower(t, src)
		switch {
		case l.Refused():
			t.Errorf("%s: refused: %v", c.Name(), l.Err())
		case c.Legacy:
			if a := typed(t, l.Policy).ACLs[0]; len(l.Patch) != 2 || a.Proto != c.Proto || !slices.Equal(a.Dst, []string{portforms.Tag(portforms.Target) + ":" + c.Ports}) {
				t.Errorf("%s: lowered to %+v by %+v", c.Name(), a, l.Patch)
			}
		case string(l.Policy) != src || len(l.Patch) != 0 || len(l.Rewrites) != 0:
			t.Errorf("%s: changed: %+v", c.Name(), l)
		}
		// An app capability's tests are REFUSED (#144), and no other form's.
		if app := len(l.Changes) == 1 && l.Changes[0].Capability == engine.AppGrants; app != c.App || (!app && len(l.Changes) != 0) {
			t.Errorf("%s: changes %+v", c.Name(), l.Changes)
		}
	}
}

// A form they don't give refuses the run, where it's written (0055, 0063).
func TestLowerRefusesUnreadableForms(t *testing.T) {
	refused := func(src, at string) {
		t.Helper()
		l := lower(t, src)
		if len(l.Refusals) != 1 || l.Policy != nil || l.Patch != nil {
			t.Errorf("%s: not refused once: %+v", src, l)
			return
		}
		if r := l.Refusals[0]; r.Engine != Name || r.Capability != engine.GrantsACLs || r.Pointer != at || r.Reason == "" {
			t.Errorf("%s: %+v, want one at %s", src, r, at)
		}
	}
	for _, b := range portforms.BadRules() {
		refused(string(b.Policy()), "/"+b.Section+"/0"+b.At)
	}
	// In the file's own spelling, and in a rule that's left out anyway.
	refused(`{"ACLs": [{"Action": "accept", "Src": ["*"], "Dst": ["*:*", "*:0-90"]}]}`, "/ACLs/0/Dst/1")
	refused(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}, {"src": ["*"], "dst": ["ipset:a"], "ip": ["80,443"]}], "ipsets": {"ipset:a": ["add 192.0.2.0/24"]}}`, "/grants/1/ip/0")
	// An ACL's action, which can only be accept. What's missing is said of the
	// rule.
	for _, action := range []string{`"drop"`, `"deny"`, `"check"`, `"Accept"`, `" accept"`, `""`, `null`} {
		refused(`{"acls": [{"action": `+action+`, "src": ["*"], "dst": ["*:*"]}]}`, "/acls/0/action")
	}
	refused(`{"acls": [{"src": ["*"], "dst": ["*:*"]}]}`, "/acls/0")
	refused(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}], "ACLs": [{"Action": "drop", "Src": ["tag:a"], "Dst": ["tag:b:22"]}]}`, "/ACLs/0/Action")
	// An ACL with no destination opens nothing, and has no port to read.
	for _, acl := range []string{`{"action": "accept", "src": ["*"]}`, `{"action": "accept", "src": ["*"], "dst": []}`, `null`} {
		if l := lower(t, `{"acls": [`+acl+`]}`); l.Refused() {
			t.Errorf("%s: refused: %+v", acl, l.Refusals)
		}
	}
}

func FuzzLower(f *testing.F) {
	f.Add(everything)
	f.Add(`{"ACLs": [{"action": "accept", "users": ["autogroup:admin"], "ports": ["*:*"]}]}`)
	f.Add(`{"grants": [{"src": ["100.64.0.1"], "dst": ["autogroup:owner"], "ip": ["*"]}], "tagOwners": {"tag:a": ["autogroup:auditor"]}}`)
	users := []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}, {Login: "olga@example.com", Roles: []string{"owner", "admin"}}}
	f.Fuzz(func(t *testing.T, src string) {
		pf, err := policy.Parse([]byte(src))
		if err != nil {
			return
		}
		l, err := Lower(model.Tailnet{Policy: pf, Users: users})
		if err != nil {
			t.Fatalf("lowering failed: %v", err)
		}
		if l.Refused() {
			return
		}
		got, err := engine.ApplyPatch([]byte(src), l.Patch)
		if err != nil || string(got) != string(l.Policy) {
			t.Fatalf("patch: %v", err)
		}
		// The copy holds no role autogroup, IP set, test or key headscale
		// doesn't take.
		cf, err := policy.Parse(l.Policy)
		if err != nil {
			t.Fatal(err)
		}
		if len(cf.Unknown) > 0 || cf.Policy.Tests != nil || cf.Policy.SSHTests != nil || cf.Policy.IPSets != nil || cf.Policy.Postures != nil {
			t.Fatalf("copy %s", l.Policy)
		}
		for _, r := range cf.References() {
			// In the places the lowering owns. A role autogroup elsewhere,
			// such as a group's member, isn't valid in Tailscale either.
			lowered := r.Role == "src" || r.Role == "dst" || r.Role == "via" || r.Role == "owner" || r.Role == "approver"
			if _, ok := roleAutogroups[r.Value]; ok && lowered {
				t.Fatalf("role autogroup left at %s", r.Pointer)
			}
			// In a rule. Elsewhere (a group's name, say) Tailscale and
			// headscale both reject it, and Start reports headscale's
			// refusal.
			if r.Kind == policy.IPSet && (r.Role == "src" || r.Role == "dst" || r.Role == "via") {
				t.Fatalf("IP set left at %s", r.Pointer)
			}
		}
	})
}

// A nodeAttrs entry that doesn't say whose devices it's for could be about
// any of them. An empty list is about none.
func TestLowerNodeAttrsWithNoTarget(t *testing.T) {
	l := lower(t, `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}], "nodeAttrs": [
		{"attr": ["funnel"]}, {"target": null, "attr": ["x"]}, {"target": [], "attr": ["x"]}, {"target": ["tag:prod"], "attr": ["x"]}]}`)
	ch := changes(l)
	for at, want := range map[string][]string{"/nodeAttrs/0": {"*"}, "/nodeAttrs/1": {"*"}, "/nodeAttrs/2": {}, "/nodeAttrs/3": {"tag:prod"}} {
		if c, ok := ch[at]; !ok || !slices.Equal(c.Targets, want) {
			t.Errorf("%s: %+v, want the targets %v", at, c, want)
		}
	}
}

// An ssh rule refuses the run only for a form in 0065's table of refusals. The
// copy leaves out any other that headscale may not take, and says so.
func TestLowerSSHForms(t *testing.T) {
	plain := lower(t, string(sshforms.Policy()), sshforms.Users()...)
	for _, c := range sshforms.Forms() {
		t.Run(c.Name, func(t *testing.T) {
			l := lower(t, string(sshforms.Policy(c.Rule)), sshforms.Users()...)
			if l.Refused() != c.Refused() {
				t.Fatalf("%s: refused: %v", c.Rule, l.Err())
			}
			if c.Refused() {
				if r := l.Refusals[0]; r.Capability != engine.SSH || r.Pointer != strings.TrimSuffix("/ssh/0"+c.At, "/") || !strings.Contains(r.Reason, c.Why) {
					t.Errorf("%s: %+v, want %s at %s", c.Rule, r, c.Why, c.At)
				}
				return
			}
			p := typed(t, l.Policy)
			got, left := changes(l)["/ssh/0"]
			// Nobody a rule names may be in the lab, which is exact.
			gone := slices.ContainsFunc(l.Rewrites, func(r engine.Rewrite) bool { return r.Pointer == "/ssh/0" && r.Now == "(removed)" })
			if got.Capability != c.Headscale || left && got.Kind != engine.Removed || (len(p.SSH) == 0) != (left || gone) {
				t.Errorf("%s: change %+v, want %q; the copy has %+v", c.Rule, got, c.Headscale, p.SSH)
			}
			// Tailscale's API refuses a rule with nobody on one side (0065), so a copy
			// never becomes one either.
			for _, r := range p.SSH {
				if len(r.Src) == 0 || len(r.Dst) == 0 || len(r.Users) == 0 {
					t.Errorf("%s: the copy has a rule that lacks a side: %+v", c.Rule, r)
				}
			}
			// Nothing else in the copy depends on it.
			p.SSH = nil
			if want := typed(t, plain.Policy); !reflect.DeepEqual(p, want) {
				t.Errorf("%s: the rest of the copy is %+v, not %+v", c.Rule, p, want)
			}
		})
	}
}

// headscale takes a user as an ssh rule's destination only when it's a source
// too, spelled the same.
func TestLowerSSHUserWhoIsNoSource(t *testing.T) {
	l := lower(t, string(sshforms.Policy(`{"action": "accept", "src": ["Alice@example.com"], "dst": ["alice@example.com"], "users": ["root"]}`)), sshforms.Users()...)
	if got := changes(l)["/ssh/0"]; !strings.Contains(got.Reason, `"alice@example.com" isn't written among its sources`) {
		t.Errorf("%+v", got)
	}
}

// notPeople are sources that may not be beside autogroup:self, with what the refusal
// says of each. An ACL may have *, and a grant may not (0072).
var notPeople = map[string]string{
	"tag:prod": "a tag", "autogroup:tagged": "every tagged device", "192.0.2.1": "an address", "192.0.2.0/24": "an address",
	"100.64.0.0/10": "an address", "web": "a host", "autogroup:danger-all": "everybody, outsiders too", "*": "every device, the tagged ones too",
	"autogroup:shared": "people outside the tailnet", "ipset:office": "an IP set", " tag:prod": "a tag",
	// What isn't on the docs' list is refused, whatever it is.
	"laptop": "no user, group or role", "svc:web": "no user, group or role", "Group:eng": "no user, group or role", "": "no user, group or role",
}

// misplacedNames are autogroups in a place where headscale takes none, or that it
// doesn't know, with what the refusal says, by the rule's list.
var misplacedNames = map[string]map[string]string{
	"src": {
		"autogroup:self": "only as a destination", "autogroup:internet": "only as a destination", " autogroup:self": "only as a destination",
		"autogroup:members": "Write autogroup:member", "autogroup:nonroot": "Check its spelling", "autogroup:Member": "Check its spelling",
		"autogroup:": "Check its spelling", " autogroup:admin": "Take out the spaces",
	},
	"dst": {
		"autogroup:danger-all": "only as a source", "autogroup:members": "Write autogroup:member", "autogroup:nonroot": "Check its spelling",
		"autogroup:Self": "Check its spelling", "autogroup:Internet": "Check its spelling", " autogroup:admin": "Take out the spaces",
	},
	"via": {"autogroup:tagged": "only tags", "autogroup:member": "only tags", "autogroup:admin": "only tags"},
}

// misplacedRule is a policy whose first rule has these names in one of its lists,
// or "" where that kind of rule has no such list.
func misplacedRule(section, field string, names ...string) string {
	lists := map[string][]string{"src": {"alice@example.com"}, "dst": {"tag:prod"}}
	lists[field] = names
	const head = `{"tagOwners": {"tag:prod": []}, `
	const kept = `{"src": ["alice@example.com"], "dst": ["tag:prod`
	quoted := func(names []string, port string) string { return `["` + strings.Join(names, port+`", "`) + port + `"]` }
	if section == "grants" {
		via := ""
		if field == "via" {
			via = `, "via": ` + quoted(names, "")
		}
		return head + `"grants": [{"src": ` + quoted(lists["src"], "") + `, "dst": ` + quoted(lists["dst"], "") + via + `, "ip": ["tcp:80"]}, ` + kept + `"], "ip": ["tcp:80"]}]}`
	}
	if field == "via" {
		return ""
	}
	src, dst := "src", "dst"
	if section == "users" {
		src, dst = "users", "ports"
	}
	return head + `"acls": [{"action": "accept", "` + src + `": ` + quoted(lists["src"], "") + `, "` + dst + `": ` + quoted(lists["dst"], ":80") + `}, ` +
		strings.Replace(kept, `{`, `{"action": "accept", `, 1) + `:80"]}]}`
}

// An autogroup where headscale takes none refuses the run with its place, whatever
// the rest of the rule says. headscale would say so only once the lab is up (0072).
func TestLowerMisplacedAutogroups(t *testing.T) {
	for _, section := range []string{"grants", "acls", "users"} {
		for field, names := range misplacedNames {
			beside := map[string]string{"src": "alice@example.com", "dst": "tag:prod", "via": "tag:prod"}[field]
			at := map[string]string{"grants": "/grants/0/" + field, "acls": "/acls/0/" + field, "users": map[string]string{"src": "/acls/0/users", "dst": "/acls/0/ports"}[field]}[section]
			for name, says := range names {
				for i, list := range [][]string{{name}, {beside, name}} {
					src := misplacedRule(section, field, list...)
					if src == "" {
						continue
					}
					l := lower(t, src)
					if len(l.Refusals) != 1 {
						t.Errorf("%s, %s %q, beside %d others: refusals %v", section, field, name, i, l.Refusals)
						continue
					}
					if r := l.Refusals[0]; r.Capability != engine.UnclearName || r.Pointer != at+"/"+strconv.Itoa(i) || !strings.Contains(r.Reason, says) {
						t.Errorf("%s, %s %q: %+v, want %q", section, field, name, r, says)
					}
				}
			}
		}
		// The controls: each autogroup in a place headscale takes it.
		for field, names := range map[string][]string{
			"src": {"autogroup:member", "autogroup:tagged", "autogroup:danger-all"},
			"dst": {"autogroup:member", "autogroup:tagged", "autogroup:self", "autogroup:internet"},
		} {
			for _, name := range names {
				if l := lower(t, misplacedRule(section, field, name)); l.Refused() || len(l.Changes) != 0 || !strings.Contains(string(l.Policy), name) {
					t.Errorf("%s, %s %s: %v %+v", section, field, name, l.Err(), l.Changes)
				}
			}
		}
	}
	// Beside autogroup:self too it's refused once, for the place it's in.
	if l := lower(t, selfRule("grants", "autogroup:self")); len(l.Refusals) != 1 || l.Refusals[0].Capability != engine.UnclearName {
		t.Errorf("autogroup:self to autogroup:self: %v", l.Refusals)
	}
}

// admins are the lab's users, with every one's roles.
var admins = []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}, {Login: "bob@example.com", Roles: []string{"member"}}}

// A role may be the source of autogroup:self, as the docs say, and becomes the users
// who hold it. Nobody else's devices come with it (0072).
func TestLowerRoleToSelf(t *testing.T) {
	for _, section := range []string{"grants", "acls", "users"} {
		at := map[string]string{"grants": "/grants/0", "acls": "/acls/0", "users": "/acls/0"}[section]
		list := map[string]string{"grants": "/src/0", "acls": "/src/0", "users": "/users/0"}[section]
		l := lower(t, selfRule(section, "autogroup:admin"), admins...)
		if l.Refused() || len(l.Changes) != 0 || !strings.Contains(string(l.Policy), "autogroup:self") || strings.Contains(string(l.Policy), "autogroup:admin") ||
			!slices.ContainsFunc(l.Rewrites, func(r engine.Rewrite) bool {
				return r.Pointer == at+list && r.Was == "autogroup:admin" && r.Now == "alice@example.com"
			}) {
			t.Errorf("%s: %v %+v\n%s", section, l.Err(), l.Rewrites, l.Policy)
		}
		// With a source that isn't people beside it, the run is refused.
		if l := lower(t, selfRule(section, "autogroup:admin", "tag:prod"), admins...); len(l.Refusals) != 1 || l.Refusals[0].Pointer != at+strings.TrimSuffix(list, "0")+"1" {
			t.Errorf("%s, beside a tag: %v", section, l.Refusals)
		}
		// Nobody holds the role: the rule goes, which is exact.
		if l := lower(t, selfRule(section, "autogroup:auditor"), admins...); l.Refused() || len(l.Changes) != 0 || strings.Contains(string(l.Policy), "autogroup:self") {
			t.Errorf("%s, a role nobody holds: %v\n%s", section, l.Err(), l.Policy)
		}
		// Nobody knows who holds it: the rule is left out, and its tests are REFUSED.
		if l := lower(t, selfRule(section, "autogroup:admin"), model.User{Login: "alice@example.com"}); l.Refused() || changes(l)[at].Capability != engine.UnclearName {
			t.Errorf("%s, a role nobody is known to hold: %v %+v", section, l.Err(), l.Changes)
		}
	}
}

// selfRule is a policy with one rule to autogroup:self, from these sources.
func selfRule(section string, src ...string) string {
	list := `["` + strings.Join(src, `", "`) + `"]`
	rule := map[string]string{
		"grants": `"grants": [{"src": ` + list + `, "dst": ["autogroup:self"], "ip": ["tcp:80"]}, `,
		"acls":   `"acls": [{"action": "accept", "src": ` + list + `, "dst": ["tag:prod:80", "autogroup:self:80"]}, `,
		"users":  `"acls": [{"action": "accept", "users": ` + list + `, "ports": ["autogroup:self:*"]}, `,
	}[section]
	other := `{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod:80"]}`
	if section == "grants" {
		other = `{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"]}`
	}
	return `{"groups": {"group:eng": ["alice@example.com"]}, "tagOwners": {"tag:prod": []}, "hosts": {"web": "192.0.2.10"}, ` + rule + other + `]}`
}

// A rule from something other than people to autogroup:self refuses the run, and
// says which source: headscale would reject the whole policy, and so does
// Tailscale's API (0072).
func TestLowerSelfSources(t *testing.T) {
	for _, section := range []string{"grants", "acls", "users"} {
		at := map[string]string{"grants": "/grants/0/src/", "acls": "/acls/0/src/", "users": "/acls/0/users/"}[section]
		for src, what := range notPeople {
			if src == "*" && section != "grants" {
				continue
			}
			for i, l := range []engine.Lowering{lower(t, selfRule(section, src)), lower(t, selfRule(section, "alice@example.com", src))} {
				if len(l.Refusals) != 1 {
					t.Errorf("%s, %s, beside %d others: refusals %v", section, src, i, l.Refusals)
					continue
				}
				if r := l.Refusals[0]; r.Capability != engine.AutogroupMember || r.Pointer != at+string(rune('0'+i)) || !strings.Contains(r.Reason, " is "+what+". ") || !strings.Contains(r.Reason, "Write autogroup:member") {
					t.Errorf("%s, %s: %+v", section, src, r)
				}
			}
		}
		// The controls: people, and * in an ACL, stay as they're written.
		for _, src := range []string{"alice@example.com", "group:eng", "autogroup:member", "*"} {
			if src == "*" && section == "grants" {
				continue
			}
			l := lower(t, selfRule(section, src))
			if l.Refused() || len(l.Changes) != 0 || !strings.Contains(string(l.Policy), `"`+src+`"`) {
				t.Errorf("%s, %s: %v %+v", section, src, l.Err(), l.Changes)
			}
		}
		// The same source elsewhere is no matter.
		if l := lower(t, strings.ReplaceAll(selfRule(section, "tag:prod"), "autogroup:self", "tag:prod")); l.Refused() {
			t.Errorf("%s, a tag to a tag: %v", section, l.Err())
		}
	}
	// Two places, each named.
	if l := lower(t, selfRule("grants", "tag:prod", "alice@example.com", "*")); len(l.Refusals) != 2 {
		t.Errorf("two such sources: %v", l.Refusals)
	}
}

// ownedByMembers is a policy where every member owns a tag.
const ownedByMembers = `{
	"tagOwners": {"tag:prod": ["alice@example.com", "autogroup:member", "autogroup:admin", "autogroup:tagged"], "tag:db": ["alice@example.com"]},
	"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self", "tag:prod"], "ip": ["tcp:80"]}],
}`

// headscale takes no autogroup as a tag's owner, so the lab's admin owns the
// tag there. Nothing else in the copy changes.
func TestLowerMemberOwnsATag(t *testing.T) {
	l := lower(t, ownedByMembers)
	if l.Refused() || len(l.Changes) != 0 || len(l.Patch) != 1 || len(l.Rewrites) != 1 {
		t.Fatalf("%v: %+v", l.Err(), l)
	}
	if r := l.Rewrites[0]; r.Pointer != "/tagOwners/tag:prod" || r.Was != "alice@example.com, autogroup:member, autogroup:admin, autogroup:tagged" || r.Now != "alice@example.com, "+LabAdmin || !strings.Contains(r.Reason, "autogroup:member") {
		t.Errorf("rewrite %+v", r)
	}
	want := typed(t, []byte(ownedByMembers))
	want.TagOwners["tag:prod"] = []string{"alice@example.com", LabAdmin}
	if got := typed(t, l.Policy); !reflect.DeepEqual(got, want) {
		t.Errorf("the copy is %+v, want %+v", got, want)
	}
	// An autogroup the docs let own no tag refuses the run, with its place.
	for _, owner := range []string{"autogroup:self", "autogroup:internet", "autogroup:shared", "autogroup:danger-all", "autogroup:members"} {
		l := lower(t, `{"tagOwners": {"tag:prod": ["alice@example.com", "`+owner+`"]}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
		if len(l.Refusals) != 1 || l.Refusals[0].Pointer != "/tagOwners/tag:prod/1" || !strings.Contains(l.Refusals[0].Reason, owner) {
			t.Errorf("%s owns a tag: %v", owner, l.Refusals)
		}
	}
}
