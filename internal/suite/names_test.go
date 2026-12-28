package suite

import (
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Each form a rule's source or destination can take, against a tagged device
// and two users', each pinned and not. A form that isn't read exactly may name
// every device, so the page never says "No rule" because of it (0054).
func TestNaming(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"hosts": {"nas": "100.64.0.9", "web": "100.64.0.10", "bob": "100.64.0.10", "net": "100.64.0.0/10", "lan": "192.0.2.0/24", "bad": "nowhere", "none": null},
		"groups": {
			"group:eng": ["alice@example.com"], "group:case": ["Alice@example.com"], "group:empty": [], "group:null": null,
			"group:domain": ["user:*@example.com"], "group:both": ["alice@example.com", "user:*@example.org"], "group:nested": ["group:eng"]
		},
		"grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f,
		Users: []model.User{
			{Login: "alice@example.com", Roles: []string{"owner"}}, {Login: "bob@example.com"},
			{Login: "carol@example.com", Roles: []string{"admin"}},
		},
		Devices: []model.Device{
			{Name: "web", Tags: []string{"tag:prod"}, IPv4: "100.64.0.10"},
			{Name: "db", Tags: []string{"tag:db"}},
			{Name: "alice", User: "alice@example.com", IPv4: "100.64.0.11"},
			{Name: "bob", User: "bob@example.com"},
			{Name: "carol", User: "carol@example.com"},
		}})
	// A letter for each device: y names it, n doesn't, ? may.
	const any = "?????"
	for _, c := range []struct{ id, src, dst string }{
		{"*", "yyyyy", "yyyyy"},
		{"", any, any}, // a null
		// Tags.
		{"tag:prod", "ynnnn", "ynnnn"},
		{"tag:none", "nnnnn", "nnnnn"},
		{"tag:Prod", "?nnnn", "?nnnn"},
		{"tag:*", any, any},
		{"tag:prod:80", any, any},
		{"Tag:prod", any, any},
		// Logins.
		{"alice@example.com", "nnynn", "nnynn"},
		{"Alice@example.com", "nn?nn", "nn?nn"},
		{"dave@example.com", "nnnnn", "nnnnn"},
		{"user:*@example.com", any, any},
		{"user:alice@example.com", any, any},
		{"*@example.com", any, any},
		{"localpart:*@example.com", any, any},
		{"alice@", any, any},
		{"alice@example.com:80", any, any},
		{" alice@example.com", any, any},
		// Groups.
		{"group:eng", "nnynn", "nnynn"},
		{"group:case", "nn?nn", "nn?nn"},
		{"group:empty", "nnnnn", "nnnnn"},
		{"group:null", any, any},
		{"group:domain", any, any},
		{"group:both", "??y??", "??y??"},
		{"group:nested", any, any},
		{"group:Eng", any, any},
		{"group:synced@example.com", any, any},
		// Autogroups. Nobody lists bob's roles, and nobody says whether the
		// owner is an admin.
		{"autogroup:member", "nnyyy", "nnyyy"},
		{"autogroup:tagged", "yynnn", "yynnn"},
		{"autogroup:self", any, "nnyyy"},
		{"autogroup:internet", any, "nnnnn"},
		{"autogroup:danger-all", "yyyyy", any},
		{"autogroup:owner", "nny?n", "nny?n"},
		{"autogroup:admin", "nn??y", "nn??y"},
		{"autogroup:it-admin", "nnn?n", "nnn?n"},
		{"autogroup:shared", any, any},
		{"autogroup:Member", any, any},
		{"autogroup:new", any, any},
		// Addresses, and the hosts that name them.
		{"100.64.0.10", "y?n??", "y?n??"},
		{"web", "y?n??", "y?n??"}, // a device's name too, with its address
		{"bob", any, any},         // and with another's
		{"nas", "n?n??", "n?n??"},
		{"100.64.0.0/10", "y?y??", "y?y??"},
		{"net", "y?y??", "y?y??"},
		{"0.0.0.0/0", "y?y??", "y?y??"},
		{"100.64.0.10/31", "y?y??", "y?y??"},
		{"100.65.0.0/16", "n?n??", "n?n??"},
		{"192.0.2.0/24", "nnnnn", "nnnnn"},
		{"lan", "nnnnn", "nnnnn"},
		{"100.64.0.10-100.64.0.11", any, any},
		{"0.0.0.0-255.255.255.255", any, any},
		{"192.0.2.1-192.0.2.9", "nnnnn", "nnnnn"},
		{"192.0.2.9-192.0.2.1", any, any},
		{"192.0.2.1-2001:db8::1", any, any},
		{"fd7a:115c:a1e0::1", any, any},
		{"fd7a:115c:a1e0::/48", any, any},
		{"::/0", any, any},
		{"::ffff:100.64.0.10", any, any},
		{"2001:db8::1", "nnnnn", "nnnnn"},
		{"bad", any, any},
		{"none", any, any},
		// Names the policy doesn't define, and what tailsuite doesn't know.
		{"db", any, any},
		{"Nas", any, any},
		{"ipset:x", any, any},
		{"svc:web", any, any},
		{"service:web", any, any},
		{"posture:up", any, any},
		{"something:new", any, any},
	} {
		for side, want := range map[Side]string{AsSource: c.src, AsDestination: c.dst} {
			var got strings.Builder
			for _, n := range r.Naming(c.id, side) {
				got.WriteString(map[Naming]string{Names: "y", NamesNot: "n", MayName: "?"}[n])
			}
			if got.String() != want {
				t.Errorf("%q, side %d: %s, want %s", c.id, side, got.String(), want)
			}
		}
	}
}

// What a section defines isn't settled when a key in it is written twice.
func TestNamingInAMisreadSection(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"hosts": {"nas": "100.64.0.9", "nas": "100.64.0.10"},
		"groups": {"group:eng": ["alice@example.com"], "group:eng": []}, "grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f, Devices: []model.Device{{Name: "web", Tags: []string{"tag:prod"}, IPv4: "100.64.0.11"}}})
	for _, id := range []string{"nas", "group:eng"} {
		if got := r.Naming(id, AsSource); got[0] != MayName {
			t.Errorf("%s: %v, want MayName", id, got)
		}
	}
}

// autogroup:self joins one user's own devices, and nobody else's.
func TestJoinsSelf(t *testing.T) {
	r := NewResolver(model.Tailnet{Devices: []model.Device{
		{Name: "a1", User: "alice@example.com"}, {Name: "a2", User: "alice@example.com"},
		{Name: "a3", User: "Alice@example.com"}, {Name: "b", User: "bob@example.com"},
		{Name: "t", User: "alice@example.com", Tags: []string{"tag:prod"}},
	}})
	for src, want := range map[string]string{
		"*":                  "a1>a2 a1>a3? a2>a1 a2>a3? a3>a1? a3>a2?",
		"alice@example.com":  "a1>a2 a1>a3? a2>a1 a2>a3? a3>a1? a3>a2?",
		"user:*@example.com": "a1>a2? a1>a3? a2>a1? a2>a3? a3>a1? a3>a2?",
		"tag:prod":           "",
	} {
		var got []string
		for _, j := range r.Joins(src, "autogroup:self") {
			s := j.From + ">" + j.To
			if !j.Sure {
				s += "?"
			}
			got = append(got, s)
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s to autogroup:self: %s, want %s", src, s, want)
		}
	}
}

// A policy test's proto is read by name, as a rule's is.
func TestPolicyTestProtocols(t *testing.T) {
	for in, want := range map[string][]string{
		"": {"tcp", "udp"}, "TCP": {"tcp"}, "6": {"tcp"}, "17": {"udp"}, "132": {"sctp"}, "sctp": {"sctp"}, "253": {"253"}, "quic": {"quic"},
		"ip-in-ip": {"ip-in-ip"}, "ipv4": {"ip-in-ip"}, "4": {"ip-in-ip"},
	} {
		if got := protocols(in); !slices.Equal(got, want) {
			t.Errorf("protocols(%q) = %v, want %v", in, got, want)
		}
	}
}
