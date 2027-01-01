package tailscale

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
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

func typed(t *testing.T, b []byte) policy.Policy {
	t.Helper()
	f, err := policy.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Unknown) > 0 {
		t.Fatalf("the copy has unknown keys: %v", f.Unknown)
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

func TestTagForUserIsDeterministicAndValid(t *testing.T) {
	a, b := TagForUser("alice@example.com"), TagForUser("alice@example.com")
	if a != b || !strings.HasPrefix(a, "tag:tu-alice-") {
		t.Fatalf("TagForUser(alice) = %q, %q", a, b)
	}
	if TagForUser("bob@example.com") == a {
		t.Fatal("two users share a tag")
	}
	for _, login := range []string{"@example.com", "a+b.c@example.com", "Bob@Example.COM", ""} {
		tag := TagForUser(login)
		if !strings.HasPrefix(tag, "tag:tu-") || strings.ContainsAny(tag, "@ .+") {
			t.Errorf("TagForUser(%q) = %q isn't a valid tag", login, tag)
		}
	}
}

const startupPolicy = `// Synthetic: a small startup's first segmented policy.
{
	"groups": {"group:eng": ["alice@example.com", "bob@example.com"]},
	"tagOwners": {"tag:prod": ["autogroup:admin"], "tag:db": ["autogroup:admin"]},
	"grants": [
		// Engineers reach the web tier over HTTP.
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
		{"src": ["alice@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
	],
	"tests": [{"src": "alice@example.com", "accept": ["tag:prod:80"]}],
}`

func TestLowerStartupPolicy(t *testing.T) {
	users := []model.User{{Login: "alice@example.com"}, {Login: "bob@example.com"}}
	l := lower(t, startupPolicy, users...)
	if l.Refused() {
		t.Fatalf("refused: %v", l.Err())
	}
	p := typed(t, l.Policy)
	if p.Groups != nil || p.Tests != nil {
		t.Errorf("groups or tests left: %+v", p)
	}
	alice, bob := TagForUser("alice@example.com"), TagForUser("bob@example.com")
	if !slices.Equal(p.Grants[0].Src, []string{alice, bob}) {
		t.Errorf("group src = %v, want %v", p.Grants[0].Src, []string{alice, bob})
	}
	if !slices.Equal(p.Grants[2].Src, []string{alice}) {
		t.Errorf("alice src = %v", p.Grants[2].Src)
	}
	for _, tag := range []string{"tag:prod", "tag:db", alice, bob} {
		owners, ok := p.TagOwners[tag]
		if !ok || owners == nil || len(owners) != 0 {
			t.Errorf("tagOwners[%s] = %v, %v; want [] defined", tag, owners, ok)
		}
	}
	// Every rewrite is recorded, including tag owners becoming [].
	if len(l.Rewrites) == 0 {
		t.Fatal("no rewrites recorded")
	}
	var sawOwner, sawGroup, sawUser bool
	for _, r := range l.Rewrites {
		if r.Pointer == "" || r.Reason == "" {
			t.Errorf("rewrite %+v lacks pointer or reason", r)
		}
		if r.Was == "autogroup:admin" && r.Now == "[]" {
			sawOwner = true
		}
		if r.Was == "group:eng" {
			sawGroup = true
		}
		if r.Was == "alice@example.com" && r.Now == alice {
			sawUser = true
		}
	}
	if !sawOwner || !sawGroup || !sawUser {
		t.Errorf("rewrites missing: owner %v group %v user %v: %+v", sawOwner, sawGroup, sawUser, l.Rewrites)
	}
	if !strings.Contains(string(l.Policy), "// Engineers reach") {
		t.Error("comment lost")
	}
	if ch := changes(l)["/tests"]; ch.Capability != engine.PolicyTests || ch.Kind != engine.Removed {
		t.Errorf("tests change = %+v", ch)
	}
}

func TestLowerLeavesADefinedTagPolicyAlone(t *testing.T) {
	src := `{"tagOwners": {"tag:prod": [], "tag:db": []},
	"grants": [{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]}]}`
	l := lower(t, src)
	if l.Refused() || len(l.Patch) != 0 || len(l.Changes) != 0 || len(l.Rewrites) != 0 {
		t.Fatalf("got %+v", l)
	}
	if string(l.Policy) != src {
		t.Fatal("the copy differs from the file")
	}
}

func TestLowerRefusesHardCasesAndBadInput(t *testing.T) {
	for name, tc := range map[string]struct {
		src   string
		users []model.User
	}{
		"unknown key":                     {src: `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "newThing": true}]}`},
		"duplicate key":                   {src: `{"grants": [], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null acls":                       {src: `{"acls": null}`},
		"null grants":                     {src: `{"grants": null, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`},
		"null tagOwners":                  {src: `{"tagOwners": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null groups":                     {src: `{"groups": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null hosts":                      {src: `{"hosts": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null ssh":                        {src: `{"ssh": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null tests":                      {src: `{"tests": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"null autoApprovers":              {src: `{"autoApprovers": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"marker address":                  {src: `{"hosts": {"doc": "192.0.2.77"}, "grants": [{"src": ["doc"], "dst": ["*"], "ip": ["*"]}]}`},
		"marker as /32":                   {src: `{"grants": [{"src": ["192.0.2.77/32"], "dst": ["*"], "ip": ["*"]}]}`},
		"marker with a space":             {src: `{"grants": [{"src": [" 192.0.2.77"], "dst": ["*"], "ip": ["*"]}]}`},
		"a space, then the marker's host": {src: `{"hosts": {"doc": "192.0.2.77"}, "grants": [{"src": [" doc"], "dst": ["*"], "ip": ["*"]}]}`},
		"the marker's host, as host:doc":  {src: `{"hosts": {"doc": "192.0.2.77"}, "grants": [{"src": ["host:doc"], "dst": ["*"], "ip": ["*"]}]}`},
		"disable ipv4":                    {src: `{"disableIPv4": true, "grants": []}`},
		"default posture":                 {src: `{"postures": {"posture:a": ["node:os == 'linux'"]}, "defaultSrcPosture": ["posture:a"], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`},
		"autogroup member":                {src: `{"grants": [{"src": ["autogroup:member"], "dst": ["*"], "ip": ["*"]}]}`},
		"autogroup self":                  {src: `{"grants": [{"src": ["*"], "dst": ["autogroup:self"], "ip": ["*"]}]}`},
		"autogroup tagged":                {src: `{"grants": [{"src": ["autogroup:tagged"], "dst": ["*"], "ip": ["*"]}]}`},
		"role autogroup":                  {src: `{"grants": [{"src": ["autogroup:admin"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
		"nested group":                    {src: `{"groups": {"group:a": ["group:b"], "group:b": ["alice@example.com"]}, "grants": [{"src": ["group:a"], "dst": ["*"], "ip": ["*"]}]}`},
		"undefined group":                 {src: `{"grants": [{"src": ["group:nope"], "dst": ["*"], "ip": ["*"]}]}`},
		"empty group":                     {src: `{"groups": {"group:a": []}, "grants": [{"src": ["group:a"], "dst": ["*"], "ip": ["*"]}]}`},
		"group with tag":                  {src: `{"groups": {"group:a": ["tag:prod"]}, "grants": [{"src": ["group:a"], "dst": ["*"], "ip": ["*"]}]}`},
		"user in app grant":               {src: `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "app": {"example": [{"user": "alice@example.com"}]}}]}`},
		"all rules removed":               {src: `{"ipsets": {"ipset:a": ["add 192.0.2.0/24"]}, "grants": [{"src": ["*"], "dst": ["ipset:a"], "ip": ["*"]}]}`},
		"both users and src":              {src: `{"acls": [{"action": "accept", "src": ["*"], "users": ["*"], "dst": ["*:*"]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			l := lower(t, tc.src, tc.users...)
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

const refusedFeatures = `// Synthetic. Every feature a lab treats carefully.
{
	"groups": {"group:eng": ["alice@example.com"]},
	"tagOwners": {
		"tag:prod":     ["autogroup:admin"],
		"tag:router":   [],
		"tag:exit":     [],
		"tag:recorder": [],
	},
	"postures": {"posture:stableMac": ["node:os == 'macos'"]},
	"ipsets": {"ipset:office": ["add 192.0.2.0/24"]},
	"grants": [
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:443"], "srcPosture": ["posture:stableMac"]},
		{"src": ["group:eng"], "dst": ["ipset:office"], "ip": ["*"]},
		{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:8080"], "app": {"example": [{"ok": true}]}},
		{"src": ["tag:prod"], "dst": ["tag:exit"], "ip": ["*"], "via": ["tag:router"]},
		{"src": ["100.64.0.10"], "dst": ["tag:prod"], "ip": ["*"]},
		{"src": ["fd7a:115c:a1e0::5"], "dst": ["tag:prod"], "ip": ["*"]},
	],
	"ssh": [
		{"action": "accept", "src": ["group:eng"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:recorder"], "enforceRecorder": true},
		{"action": "check", "src": ["group:eng"], "dst": ["tag:prod"], "users": ["ubuntu"], "checkPeriod": "12h"},
		{"action": "accept", "src": ["group:eng"], "dst": ["tag:prod"], "users": ["localpart:*@example.com"]},
	],
	"tests": [{"src": "alice@example.com", "accept": ["tag:prod:443"]}],
	"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "check": ["ubuntu"]}],
	"nodeAttrs": [
		{"target": ["tag:prod"], "attr": ["funnel"]},
	],
	"autoApprovers": {
		"routes":   {"192.0.2.0/24": ["group:eng"]},
		"exitNode": ["tag:exit"],
		"services": {"svc:db": ["tag:prod"]},
	},
	"attrConfig": {"custom:team": {"type": "string", "broadcastToPeers": ["alice@example.com"]}},
	"externalTailnets": {"partner": {"externalID": "x", "allowIncomingConnections": true}},
	"derpMap": {"Regions": {}},
	"disableIPv4": false,
	"oneCGNATRoute": "mac-always",
	"acls": [{"action": "accept", "users": ["alice@example.com"], "ports": ["tag:prod:22"]}],
}`

func TestLowerRefusedFeatures(t *testing.T) {
	l := lower(t, refusedFeatures, model.User{Login: "alice@example.com"})
	if l.Refused() {
		t.Fatalf("refused: %v", l.Err())
	}
	p := typed(t, l.Policy)
	if p.Groups != nil || p.Tests != nil || p.SSHTests != nil || p.Postures != nil || p.IPSets != nil || p.NodeAttrs != nil || p.AttrConfig != nil || p.ExternalTailnets != nil {
		t.Errorf("sections left: %+v", p)
	}
	if p.DERPMap != nil || p.OneCGNATRoute != "" || p.DisableIPv4 {
		t.Errorf("exact settings left: %+v", p)
	}
	alice := TagForUser("alice@example.com")
	// The ipset grant goes; the others stay, lowered.
	if len(p.Grants) != 5 {
		t.Fatalf("%d grants, want 5: %+v", len(p.Grants), p.Grants)
	}
	if p.Grants[0].SrcPosture != nil || !slices.Equal(p.Grants[0].Src, []string{alice}) {
		t.Errorf("first grant: %+v", p.Grants[0])
	}
	if p.Grants[2].Via != nil && !slices.Equal(p.Grants[2].Via, []string{"tag:router"}) {
		t.Errorf("via changed: %+v", p.Grants[2])
	}
	// VPN addresses kept natively; IPv6 marked inexact.
	if len(p.Grants[3].Src) != 1 || p.Grants[3].Src[0] != "100.64.0.10" {
		t.Errorf("IPv4 kept: %+v", p.Grants[3])
	}
	// SSH: accept kept, check/localpart dropped, recorder removed.
	if len(p.SSH) != 1 || p.SSH[0].Recorder != nil || p.SSH[0].EnforceRecorder || !slices.Equal(p.SSH[0].Src, []string{alice}) {
		t.Errorf("ssh: %+v", p.SSH)
	}
	// Legacy ACL moved to src/dst.
	if len(p.ACLs) != 1 || !slices.Equal(p.ACLs[0].Src, []string{alice}) || p.ACLs[0].Users != nil || p.ACLs[0].Ports != nil {
		t.Errorf("acl: %+v", p.ACLs)
	}
	ch := changes(l)
	for ptr, want := range map[string]engine.Capability{
		"/grants/1":            engine.IPSets,
		"/grants/0/srcPosture": engine.Posture,
		"/grants/2/app":        engine.AppGrants,
		"/grants/5/src/0":      engine.PinnedIPv6,
		"/ssh/0/recorder":      engine.SSHRecording,
		"/ssh/1":               engine.SSHCheck,
		"/ssh/2":               engine.SSHLocalpart,
		"/postures":            engine.Posture,
		"/ipsets":              engine.IPSets,
		"/nodeAttrs/0":         engine.Funnel,
		"/attrConfig":          engine.AttrConfig,
		"/externalTailnets":    engine.ExternalTailnets,
		"/tests":               engine.PolicyTests,
		"/sshTests":            engine.PolicyTests,

		"/ssh/0/enforceRecorder": engine.SSHRecording,
	} {
		if ch[ptr].Capability != want {
			t.Errorf("%s: change %+v, want %s", ptr, ch[ptr], want)
		}
	}
	if ch["/grants/1"].Kind != engine.Removed || ch["/grants/2/app"].Kind != engine.Inexact {
		t.Errorf("kinds: %+v %+v", ch["/grants/1"], ch["/grants/2/app"])
	}
	if !slices.Equal(ch["/nodeAttrs/0"].Targets, []string{"tag:prod"}) || !slices.Equal(ch["/attrConfig"].Targets, []string{"alice@example.com"}) {
		t.Errorf("targets: %+v, %+v", ch["/nodeAttrs/0"], ch["/attrConfig"])
	}
	// AutoApprovers: group lowered, services removed.
	if !slices.Equal(p.AutoApprovers.Routes["192.0.2.0/24"], []string{alice}) || p.AutoApprovers.Services != nil {
		t.Errorf("autoApprovers: %+v", p.AutoApprovers)
	}
	// Every introduced/device tag is defined.
	if _, ok := p.TagOwners[alice]; !ok {
		t.Errorf("tagOwners lacks %s: %v", alice, p.TagOwners)
	}
}

// An approver that no tag can stand for is left out of the copy and recorded. It
// refuses no run and no test: which routes are on goes by tofu/ (0066).
func TestLowerApprovers(t *testing.T) {
	const rule = `"grants": [{"src": ["alice@example.com"], "dst": ["10.20.0.0/24"], "ip": ["tcp:9100"]}]`
	l := lower(t, `{"groups": {"group:net": ["alice@example.com", "bob@example.com"]}, "tagOwners": {"tag:router": []}, `+rule+`,
	"autoApprovers": {
		"routes": {
			"10.20.0.0/24": ["autogroup:admin", "tag:router", "alice@example.com"],
			"10.30.0.0/24": ["group:net", "group:nope"],
			"10.40.0.0/24": ["autogroup:network-admin", "autogroup:member"],
			"10.50.0.0/24": ["tag:router"],
		},
		"exitNode": ["autogroup:tagged"],
	}}`)
	if err := l.Err(); err != nil || len(l.Changes) != 0 {
		t.Errorf("%v, and changes %+v", err, l.Changes)
	}
	alice, bob := TagForUser("alice@example.com"), TagForUser("bob@example.com")
	p := typed(t, l.Policy)
	want := map[string][]string{"10.20.0.0/24": {"tag:router", alice}, "10.30.0.0/24": {alice, bob}, "10.50.0.0/24": {"tag:router"}}
	if !reflect.DeepEqual(p.AutoApprovers.Routes, want) || p.AutoApprovers.ExitNode != nil {
		t.Errorf("the copy's approvers: %+v", p.AutoApprovers)
	}
	for _, tag := range []string{alice, bob} {
		if _, ok := p.TagOwners[tag]; !ok {
			t.Errorf("an approver is %s, and tagOwners lacks it", tag)
		}
	}
	left := map[string]string{}
	for _, r := range l.Rewrites {
		if strings.HasPrefix(r.Pointer, "/autoApprovers/") && r.Now == "(removed)" {
			left[r.Pointer] = r.Was
			if !strings.Contains(r.Reason, "the lab's routes go by tofu/") {
				t.Errorf("%s: %s", r.Pointer, r.Reason)
			}
		}
	}
	if want := map[string]string{
		"/autoApprovers/routes/10.20.0.0~124/0": "autogroup:admin", "/autoApprovers/routes/10.30.0.0~124/1": "group:nope",
		"/autoApprovers/routes/10.40.0.0~124/0": "autogroup:network-admin", "/autoApprovers/routes/10.40.0.0~124/1": "autogroup:member",
		"/autoApprovers/exitNode/0": "autogroup:tagged",
	}; !maps.Equal(left, want) {
		t.Errorf("left out %v, want %v", left, want)
	}
	// A rule that names the same group still refuses the run.
	if l := lower(t, `{`+rule+`, "acls": [{"action": "accept", "src": ["group:nope"], "dst": ["*:*"]}], "autoApprovers": {"routes": {"10.20.0.0/24": ["group:nope"]}}}`); !l.Refused() {
		t.Error("a rule for an undefined group doesn't refuse the run")
	}
}

// emptyApprovers are policies whose approvers are all people, as many projects have
// them. No approver is left in the copy of either, and a section is empty. tailsuite hasn't
// seen Tailscale's API save such a policy yet: TestNoApproverIsLeft asks it (0070).
var emptyApprovers = []struct{ name, policy, copied string }{
	{"routes that admins approve", approvedBy(`{"routes": {"10.36.0.0/24": ["autogroup:admin"], "10.37.0.0/24": ["autogroup:network-admin"]}}`), `{"routes":{}}`},
	{"an exit node that admins approve", approvedBy(`{"exitNode": ["autogroup:admin"]}`), `{}`},
}

func approvedBy(approvers string) string {
	return `{
	"tagOwners": {"tag:router": ["autogroup:admin"]},
	"grants": [{"src": ["alice@example.com"], "dst": ["tag:router"], "ip": ["tcp:22"]}],
	"autoApprovers": ` + approvers + `
}`
}

func TestNoApproverIsLeftInTheCopy(t *testing.T) {
	for _, c := range emptyApprovers {
		// With the markers, as a run saves it.
		marked, err := withMarkers(lower(t, c.policy).Policy, 41000, nil, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		var saved struct{ AutoApprovers json.RawMessage }
		var got bytes.Buffer
		if err := errors.Join(json.Unmarshal(marked, &saved), json.Compact(&got, saved.AutoApprovers)); err != nil || got.String() != c.copied {
			t.Errorf("%s: the copy has %s, want %s (%v)", c.name, got.String(), c.copied, err)
		}
	}
}

func TestLowerEmptyPostureAndIPv4InRangeExact(t *testing.T) {
	l := lower(t, `{"defaultSrcPosture": [], "grants": [{"src": ["100.64.0.9"], "dst": ["tag:a"], "ip": ["*"], "srcPosture": []}]}`)
	if l.Refused() || len(l.Changes) != 0 || len(l.Rewrites) == 0 {
		t.Fatalf("refused %v changes %+v rewrites %+v", l.Err(), l.Changes, l.Rewrites)
	}
	if strings.Contains(string(l.Policy), "srcPosture") {
		t.Errorf("posture left: %s", l.Policy)
	}
}

func TestLowerPatchIsRFC6902(t *testing.T) {
	l := lower(t, refusedFeatures, model.User{Login: "alice@example.com"})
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
			t.Errorf("op without a note: %v", op)
		}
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
	f.Add(startupPolicy)
	f.Add(refusedFeatures)
	f.Add(`{"grants": []}`)
	f.Add(`{"ACLs": [{"action": "accept", "users": ["alice@example.com"], "ports": ["*:*"]}]}`)
	users := []model.User{{Login: "alice@example.com"}, {Login: "bob@example.com"}}
	f.Fuzz(func(t *testing.T, src string) {
		pf, err := policy.Parse([]byte(src))
		if err != nil {
			return
		}
		model := model.Tailnet{Policy: pf, Users: users, Devices: []model.Device{{Name: "laptop", User: "alice@example.com"}}}
		l, err := Lower(model)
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
		cf, err := policy.Parse(l.Policy)
		if err != nil {
			t.Fatal(err)
		}
		if len(cf.Unknown) > 0 || cf.Policy.Tests != nil || cf.Policy.SSHTests != nil ||
			cf.Policy.Groups != nil || cf.Policy.IPSets != nil || cf.Policy.Postures != nil ||
			cf.Policy.AttrConfig != nil || cf.Policy.ExternalTailnets != nil || cf.Policy.NodeAttrs != nil {
			t.Fatalf("copy left refused pieces: %s", l.Policy)
		}
		for _, r := range cf.References() {
			if r.Kind == policy.User {
				t.Fatalf("user left at %s: %s", r.Pointer, l.Policy)
			}
			if r.Kind == policy.Group {
				t.Fatalf("group left at %s: %s", r.Pointer, l.Policy)
			}
			if r.Kind == policy.Tag {
				if owners, ok := cf.Policy.TagOwners[r.Value]; !ok || owners == nil {
					t.Fatalf("tag %s at %s isn't in tagOwners: %s", r.Value, r.Pointer, l.Policy)
				}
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

// A login that isn't written as the docs write one could be anybody, so its
// tag is never recorded as that user's. In a group it refuses the run.
func TestLowerNeverCallsAnOddLoginExact(t *testing.T) {
	odd := []string{"user:*@example.com", "*@example.com", "user:alice@example.com", "localpart:*@example.com", "alice@", " alice@example.com", "[alice@example.com]"}
	reason := func(l engine.Lowering, was string) string {
		i := slices.IndexFunc(l.Rewrites, func(r engine.Rewrite) bool { return r.Was == was })
		if i < 0 {
			t.Fatalf("no rewrite of %q in %+v", was, l.Rewrites)
		}
		return l.Rewrites[i].Reason
	}
	for _, id := range odd {
		l := lower(t, `{"grants": [{"src": ["`+id+`", "bob@example.com"], "dst": ["*"], "ip": ["*"]}]}`)
		if l.Refused() {
			t.Fatalf("%q in a rule refuses the run: %+v", id, l.Refusals)
		}
		if why := reason(l, id); !strings.Contains(why, "nobody can say whose devices it names") || policy.LoginShaped(id) && strings.Contains(why, "isn't a login") {
			t.Errorf("%q: %s", id, why)
		}
		if why := reason(l, "bob@example.com"); !strings.Contains(why, "every user becomes one tag") {
			t.Errorf("a plain login: %s", why)
		}
		l = lower(t, `{"groups": {"group:eng": ["bob@example.com", "`+id+`"]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`)
		if policy.LoginShaped(id) {
			// lab.yaml takes it as a login, so it doesn't stop the run.
			if l.Refused() || !strings.Contains(reason(l, "group:eng"), "nobody can say whose devices it names") {
				t.Errorf("%q in a group: %+v %+v", id, l.Refusals, l.Rewrites)
			}
			continue
		}
		if !l.Refused() || l.Refusals[0].Pointer != "/groups/group:eng" || !strings.Contains(l.Refusals[0].Reason, id) {
			t.Errorf("%q in a group: %+v", id, l.Refusals)
		}
	}
	if l := lower(t, `{"groups": {"group:eng": ["bob@example.com", "alice@github"]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`); l.Refused() {
		t.Errorf("a group of plain logins: %+v", l.Refusals)
	} else if why := reason(l, "group:eng"); !strings.Contains(why, "a group becomes the tags of its member users") {
		t.Errorf("a group of plain logins: %s", why)
	}
	// So is a group whose name could be another's.
	if l := lower(t, `{"groups": {"group:eng ": ["bob@example.com"]}, "grants": [{"src": ["group:eng "], "dst": ["*"], "ip": ["*"]}]}`); l.Refused() || !strings.Contains(reason(l, "group:eng "), "nobody can say whose devices it names") {
		t.Errorf("a group with a space in its name: %+v %+v", l.Refusals, l.Rewrites)
	}
	// A login lab.yaml has is that user's, whatever a guest's login looks like.
	guest := model.Tailnet{Users: []model.User{{Login: "alice#ext#@example.com"}}}
	var err error
	if guest.Policy, err = policy.Parse([]byte(`{"groups": {"group:eng": ["alice#ext#@example.com"]}, "grants": [{"src": ["group:eng", "alice#ext#@example.com"], "dst": ["*"], "ip": ["*"]}]}`)); err != nil {
		t.Fatal(err)
	}
	l, err := Lower(guest)
	if err != nil || l.Refused() || !strings.Contains(reason(l, "alice#ext#@example.com"), "every user becomes one tag") || !strings.Contains(reason(l, "group:eng"), "a group becomes") {
		t.Errorf("a login lab.yaml has: %+v, %v", l, err)
	}
}

// An ssh rule refuses the run only for a form in 0065's table of refusals. The
// copy leaves out any other that Tailscale may not take, and says so.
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
			if got.Capability != c.Tailscale || left && got.Kind != engine.Removed || (len(p.SSH) == 0) != (left || gone) {
				t.Errorf("%s: change %+v, want %q; the copy has %+v", c.Rule, got, c.Tailscale, p.SSH)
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
			want := typed(t, plain.Policy)
			for tag := range p.TagOwners {
				if _, ok := want.TagOwners[tag]; !ok && strings.HasPrefix(tag, "tag:tu-") {
					delete(p.TagOwners, tag) // it stands for a login only this rule names
				}
			}
			if !reflect.DeepEqual(p, want) {
				t.Errorf("%s: the rest of the copy is %+v, not %+v", c.Rule, p, want)
			}
		})
	}
}
