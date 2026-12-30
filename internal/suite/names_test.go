package suite

import (
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Each form a rule's source or destination can take, against a tagged device
// and two users', each pinned and not. A form that isn't read exactly may name
// every device, so the page never says "No rule" because of it (0054), and the
// lab never says "closed" (0056).
func TestNaming(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"hosts": {"nas": "100.64.0.9", "web": "100.64.0.10", "bob": "100.64.0.10", "net": "100.64.0.0/10", "lan": "192.0.2.0/24", "bad": "nowhere", "none": null,
			"100.64.0.11": "192.0.2.1", "tag:host": "192.0.2.1", "nas@example.com": "192.0.2.1", "svc:nas": "192.0.2.1", "my nas": "192.0.2.1"},
		"groups": {
			"group:eng": ["alice@example.com"], "group:case": ["Alice@example.com"], "group:empty": [], "group:null": null,
			"group:domain": ["user:*@example.com"], "group:both": ["alice@example.com", "user:*@example.org"], "group:nested": ["group:eng"],
			"group:hole": ["alice@example.com", null], "group:a@example.com": ["alice@example.com"]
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
		{"[alice@example.com]", any, any},
		{"alice@example.com.", any, any},
		{"alice@github", "nnnnn", "nnnnn"},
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
		{"group:a@example.com", any, any},
		{"group:hole", "??y??", "??y??"},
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
		{"100.64.0.10", "ynnnn", "ynnnn"}, // pinned, so no other device's
		{"100.64.0.10/32", "ynnnn", "ynnnn"},
		{"web", "ynnnn", "ynnnn"}, // a device's name too, with its address
		{"bob", any, any},         // and with another's
		{"nas", "n?n??", "n?n??"},
		{"100.64.0.0/10", "yyyyy", "yyyyy"},
		{"net", "yyyyy", "yyyyy"},
		{"0.0.0.0/0", "yyyyy", "yyyyy"},
		{"100.64.0.10/10", any, any}, // the address, or the range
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
		{"2001:db8::1%tag:prod", any, any},
		{"2001:db8::1%a-2001:db8::2", any, any},
		{"bad", any, any},
		{"none", any, any},
		{"100.64.0.11", any, any}, // hosts whose names read as something else
		{"tag:host", any, any},
		{"nas@example.com", any, any},
		{"svc:nas", any, any},
		{"my nas", any, any},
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
			for i, n := range r.Naming(c.id, side) {
				if why := r.names(c.id, side, r.t.Devices[i]).why; (why != "") != (n == MayName) || strings.HasSuffix(why, ".") {
					t.Errorf("%q, side %d, %s: the reason is %q", c.id, side, r.t.Devices[i].Name, why)
				}
				got.WriteString(map[Naming]string{Names: "y", NamesNot: "n", MayName: "?"}[n])
			}
			if got.String() != want {
				t.Errorf("%q, side %d: %s, want %s", c.id, side, got.String(), want)
			}
		}
	}
}

// Names are read by a list of what's known, never of what isn't: whatever a
// character does to a name that names a device, the result names it still, or
// is another well-formed name, or can't be told. It's never quietly nobody.
// A group's or a host's name counts only when the policy defines it, so each
// result is tried defined too, as somebody else's.
func TestNamingIsAClosedList(t *testing.T) {
	lab := model.Tailnet{
		Users: []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}},
		Devices: []model.Device{
			{Name: "web", Tags: []string{"tag:prod"}, IPv4: "100.64.0.10"},
			{Name: "laptop", User: "alice@example.com", IPv4: "100.64.0.11"},
		}}
	// with is the lab's policy, and one more name somebody else has.
	with := func(id string) *Resolver {
		p := policy.Policy{Groups: map[string][]string{"group:eng": {"alice@example.com"}}, Hosts: map[string]string{"web1": "100.64.0.10"}}
		// A group isn't also a host: that would be refused for the host.
		if strings.HasPrefix(id, "group:") {
			if _, ok := p.Groups[id]; !ok {
				p.Groups[id] = []string{"bob@example.com"}
			}
		} else if _, ok := p.Hosts[id]; !ok {
			p.Hosts[id] = "192.0.2.1"
		}
		lab.Policy = &policy.File{Policy: p}
		return NewResolver(lab)
	}
	r := with("other")
	var chars []string
	for c := ' '; c <= '~'; c++ {
		chars = append(chars, string(c))
	}
	chars = append(chars, "\t", "\n", "\x00", "\u00a0", "\u200b", "\u212a", "é", "ａ")
	// What is another name, in the forms Tailscale's docs give: written here
	// apart from the reader's own patterns.
	const word, label = `[A-Za-z0-9._%+'&=~-]+`, `[A-Za-z0-9-]+`
	defined := regexp.MustCompile(`^(?:group:)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
	other := regexp.MustCompile(`^(?:tag:[A-Za-z0-9][A-Za-z0-9-]*|` + word + `@` + label + `(?:\.` + label + `)*)$`)
	v4 := func(s string) bool {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Is4()
		}
		p, err := netip.ParsePrefix(s)
		return err == nil && p.Addr().Is4() && (p == p.Masked() || !p.Overlaps(tailnetV4))
	}
	wellFormed := func(s string) bool {
		if lo, hi, ok := strings.Cut(s, "-"); ok && v4(lo) && v4(hi) {
			return true
		}
		return other.MatchString(s) || v4(s)
	}
	changed, told, elsewhere := 0, 0, 0
	for name, device := range map[string]int{
		"tag:prod": 0, "alice@example.com": 1, "group:eng": 1, "autogroup:member": 1, "autogroup:tagged": 0, "autogroup:admin": 1,
		"100.64.0.10": 0, "100.64.0.0/24": 0, "100.64.0.0/10": 1, "*": 0,
		"web1": 0,
	} {
		for _, side := range []Side{AsSource, AsDestination} {
			if got := r.Naming(name, side)[device]; got != Names {
				t.Fatalf("%q, side %d: %v, and it should name the device", name, side, got)
			}
			for at := 0; at <= len(name); at++ {
				for _, c := range chars {
					tries := []string{name[:at] + c + name[at:]}
					if at < len(name) {
						tries = append(tries, name[:at]+c+name[at+1:], name[:at]+name[at+1:])
					}
					for _, id := range tries {
						changed++
						if got := r.Naming(id, side)[device]; got == NamesNot {
							told++
							if !wellFormed(id) && id != "autogroup:member" && id != "autogroup:tagged" {
								t.Errorf("%q, side %d: names nobody, and it isn't a name in a form the docs give", id, side)
							}
						}
						// Defined as another's, in a policy that has both. An
						// address or a login isn't a host's name.
						group := strings.HasPrefix(name, "group:")
						if !group && name != "web1" || group != strings.HasPrefix(id, "group:") || id == name {
							continue
						}
						if got := with(id).Naming(id, side)[device]; got == NamesNot {
							elsewhere++
							if !defined.MatchString(id) || strings.EqualFold(id, name) {
								t.Errorf("%q, side %d, defined beside %q: names nobody, and nobody says they're two names", id, side, name)
							}
						}
						// And the plain name, beside one that looks like it.
						if got := with(id).Naming(name, side)[device]; got == NamesNot || got == Names && strings.EqualFold(strings.TrimSpace(id), name) {
							t.Errorf("%q, side %d, defined beside %q: %v", name, side, id, got)
						}
					}
				}
			}
		}
	}
	if changed < 10000 || told == 0 || elsewhere == 0 {
		t.Errorf("%d names tried, %d of them somebody else's, and %d defined as such", changed, told, elsewhere)
	}
}

// Names look alike exactly when strings.EqualFold says so without the spaces
// around them, and the first other one is given.
func TestLookalikes(t *testing.T) {
	defined := map[string]int{}
	for _, name := range []string{"k", "K", "\u212a", " k", "s", "\u017f", "\u00e9", "\u00c9", "i", "I", "\u0130", "\u0131", "\u03c3", "\u03c2", "\u03a3",
		"\xff", "\xfe", "\ufffd", "\u00df", "ss", "group:eng", "group:Eng ", "group:en", "web", "web1", ""} {
		defined[name] = 0
	}
	names := slices.Sorted(maps.Keys(defined))
	l := findLookalikes(defined)
	for _, id := range append(names, "WEB", "\tk", "nobody") {
		var want string
		i := slices.IndexFunc(names, func(k string) bool {
			return k != id && strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(id))
		})
		if i >= 0 {
			want = names[i]
		}
		if got, ok := l.of(id); got != want || ok != (i >= 0) {
			t.Errorf("%q looks like %q, %v; want %q, %v", id, got, ok, want, i >= 0)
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

// A policy test's entry is split as an ACL's destination is, and its port is
// read only as the docs write one. 0 is a port that can't be probed.
func TestPolicyTestEntries(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{
		"tag:prod:22": {"tag:prod", 22}, "100.64.0.10:443": {"100.64.0.10", 443}, "alice@example.com:65535": {"alice@example.com", 65535},
		"[fd7a:115c:a1e0::1]:22": {"fd7a:115c:a1e0::1", 22}, "[100.64.0.10]:22": {"[100.64.0.10]", 22},
		"tag:prod:022": {"tag:prod", 0}, "tag:prod:+22": {"tag:prod", 0}, "tag:prod: 22": {"tag:prod", 0}, "tag:prod:*": {"tag:prod", 0},
		"tag:prod:20-22": {"tag:prod", 0}, "tag:prod:0": {"tag:prod", 0}, "tag:prod:65536": {"tag:prod", 0},
		"[tag:prod]:22": {"[tag:prod]", 22}, "[tag:prod:22": {"[tag:prod", 22}, "web": {"web", 0},
	} {
		if host, port := splitHostPort(in); host != want.host || port != want.port {
			t.Errorf("%s: %s on %d, want %+v", in, host, port, want)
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
