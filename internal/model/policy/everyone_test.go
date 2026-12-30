package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A name in a form Tailscale's docs give for one side of a rule is never "may
// be every device" there, so a valid policy keeps its answers. Any other text
// always is, and so is a name that stands for such text. The docs were checked
// on 2026-12-29.
func TestEveryone(t *testing.T) {
	const both, source, destination = "both", "source", "destination"
	f, err := Parse([]byte(`{
		"hosts": {"web": "100.64.0.10", "all": "0.0.0.0/0", "v6": "2001:db8::/32", " *": "100.64.0.1", "100.64.0.9": "100.64.0.1", "web server": "100.64.0.1", "_büro/2": "192.0.2.0/24", "a:b": "100.64.0.1", "a@b": "100.64.0.1", " web": "100.64.0.1", "web ": "100.64.0.1",
			"star": "*", "none": null, "empty": "", "spaced": " 100.64.0.1", "lo-hi": "100.64.0.1-100.64.0.9", "login": "alice@example.com", "other": "web", "zone": "fe80::1%eth0"},
		"groups": {"group:eng": ["alice@example.com", "bob@github"], "group:empty": [], "group:none": null, "group:star": ["alice@example.com", "*"], "group:null": [null],
			"group:domain": ["user:*@example.com"], "group:nested": ["group:eng"], "group:tag": ["tag:db"], "group:member": ["autogroup:member"], "group:spaced": [" alice@example.com"],
			"group:ours@example.com": ["alice@example.com"], "group:odd@example.com": ["*"], "group:none@example.com": null,
			"group://partner/ours": ["alice@example.com"], "group://partner/odd": ["*"], "group://partner/none": null},
		"externalTailnets": {"partner": {"externalID": "x", "allowIncomingConnections": true}},
		"ipsets": {"ipset:x": ["add 192.0.2.0/24", "remove 192.0.2.33", "2001:db8::5-2001:db8::9", "host:web", "add autogroup:internet", "remove ipset:y"], "ipset:y": ["203.0.113.0/24"], "ipset:user": ["add alice@example.com", "bob@github"], "ipset:domain": ["user:*@example.com"],
			"ipset:none": null, "ipset:star": ["*"], "ipset:add-star": ["192.0.2.0/24", "add *"], "ipset:tag": ["add tag:db"], "ipset:host": ["host:star"],
			"ipset:in": ["ipset:star"], "ipset:loop": ["ipset:round"], "ipset:round": ["ipset:loop"], "ipset:undefined": ["ipset:ghost"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, side := range map[string]string{
		"alice@example.com": both, "alice@github": both, "alice@passkey": both, "user:*@example.com": both,
		"group:eng": both, "group:empty": both, "tag:db": both, "ipset:x": both, "ipset:y": both, "web": both, "host:web": both, "all": both, "v6": both,
		"100.64.0.1": both, "100.64.0.0/10": both, "0.0.0.0/0": both, "192.0.2.0/24": both, "fd7a:115c:a1e0::1": both, "::/0": both,
		"autogroup:member": both, "autogroup:members": both, "autogroup:tagged": both, "autogroup:owner": both, "autogroup:admin": both,
		"autogroup:it-admin": both, "autogroup:network-admin": both, "autogroup:billing-admin": both, "autogroup:auditor": both,
		// Forms on other pages than the two: a group an identity provider has, by
		// name or by ID, a host's name with anything but an @, and a login in an
		// IP set, which the docs' selectors page allows.
		"group:security-team@example.com": both, "group:all employees@example.com": both, "group:finance team@example.com": both, "group:Legal@example.com": both,
		"group:3ac067a2-f424-87b0-14a3-926482d83980@example.com": both, "group:ours@example.com": both, "group://partner/ours": both,
		"web server": both, "host:web server": both, "_büro/2": both, "ipset:user": both,
		"group://partner/eng": source, "tag://partner/ci": source, "[1:2:3::4]:80": source,
		"appc:github app":    destination,
		"autogroup:shared":   source,
		"autogroup:internet": destination, "autogroup:self": destination, "svc:web": destination, "svc:web-server": destination, "appc:example-app": destination,

		"": "", " ": "", " *": "", "* ": "", "**": "", "[*]": "", "*:*": "", "any": "", "everyone": "", "host:any": "", "host:*": "",
		"tag:*": "", "tag:db,*": "", "group:*": "", "ipset:*": "", "svc:*": "", "user:*": "", "*@example.com": "", "user:b*b@example.com": "",
		" alice@example.com": "", "alice@": "", "alice@example.com:22": "", "tag:": "", "tag:db ": "", "tag:db:22": "",
		"100.64.0.0-100.127.255.255": "", "fe80::1%eth0": "", " 100.64.0.1": "", "100.064.0.1": "",
		// A name that's defined, and stands for text nobody can read.
		"star": "", "host:star": "", "none": "", "empty": "", "spaced": "", "lo-hi": "", "login": "", "other": "", "zone": "", "100.64.0.9": "",
		"group:none": "", "group:star": "", "group:null": "", "group:domain": "", "group:nested": "", "group:tag": "", "group:member": "", "group:spaced": "",
		"ipset:none": "", "ipset:star": "", "ipset:add-star": "", "ipset:tag": "", "ipset:host": "", "ipset:in": "", "ipset:loop": "", "ipset:undefined": "",
		"group:odd@example.com": "", "group:none@example.com": "", "group://partner/odd": "", "group://partner/none": "", "ipset:domain": "", "a:b": "", "a@b": "", " web": "", "web ": "",
		// Close to a form the docs give, and in none.
		"group:*@example.com": "", "group:eng*@example.com": "", "group: eng@example.com": "", "group:eng @example.com": "", "group:@example.com": "", "group:eng@": "",
		"group:eng@example.com:22": "", "group:eng@*": "", "group:a@b@example.com": "", "group://partner": "", "group://partner/": "", "group:///eng": "", "group://*/eng": "",
		"tag://partner/*": "", "group://partner/eng@example.com": "", "user://partner/alice": "", "[1:2:3::4]": "", "[1:2:3::4]:080": "", "[1:2:3::4]:*": "", "[100.64.0.1]:80": "", "100.64.0.1:80": "",
		"[fe80::1%eth0]:80": "", "appc:": "", "appc: app": "", "appc:app ": "", "appc:*": "", "svc:web server": "",
		// One nothing defines.
		"group://stranger/eng": "", "tag://stranger/ci": "",
		"group:ghost": "", "ipset:ghost": "", "host:ghost": "", "ghost": "",
		"autogroup:Member": "", "autogroup:member ": "", "autogroup:": "", "autogroup:nonroot": "", "autogroup:everyone": "", "Autogroup:danger-all": "",
	} {
		for _, c := range []struct {
			side string
			read func([]string) everyone
		}{{source, f.everySource}, {destination, f.everyDestination}} {
			want := mayBeEveryone
			if side == both || side == c.side {
				want = notEveryone
			}
			if got := c.read([]string{name}); got != want {
				t.Errorf("%q as a %s: %v, want %v", name, c.side, got, want)
			}
			if got := c.read([]string{name, "*"}); got != isEveryone {
				t.Errorf("%q and * as a %s: %v", name, c.side, got)
			}
		}
	}
	if from, to := f.everySource([]string{"autogroup:danger-all"}), f.everyDestination([]string{"autogroup:danger-all"}); from != isEveryone || to != mayBeEveryone {
		t.Errorf("autogroup:danger-all: %v as a source, %v as a destination", from, to)
	}
	// A host with one of those names may be read as the host.
	if f, err = Parse([]byte(`{"hosts": {"*": "100.64.0.1", "autogroup:danger-all": "100.64.0.1", "autogroup:member": "100.64.0.1", "tag:db": "100.64.0.1", "alice@example.com": "100.64.0.1"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(f.Policy.Hosts) {
		if from, to := f.everySource([]string{name}), f.everyDestination([]string{name}); from != mayBeEveryone || to != mayBeEveryone {
			t.Errorf("a host named %s: %v as a source, %v as a destination", name, from, to)
		}
	}
	// None given isn't the same as an empty list, which is nobody.
	if none, empty := f.everySource(either(nil, nil)), f.everySource(either([]string{}, nil)); none != mayBeEveryone || empty != notEveryone {
		t.Errorf("no sources: %v; an empty list: %v", none, empty)
	}
}

// Each IP set is read once, however many others name it: here each names the
// next one twice, a hundred deep. The time limit is so that this test can only
// fail, and never hang.
func TestNestedIPSetsAreReadOnce(t *testing.T) {
	const deep = 100
	nested := func(last string) string {
		var sets, rules strings.Builder
		for i := range deep {
			fmt.Fprintf(&sets, `"ipset:%d": ["ipset:%d", "remove ipset:%d"], `, i, i+1, i+1)
			fmt.Fprintf(&rules, `{"src": ["ipset:%d"], "dst": ["*"], "ip": ["*"]}, `, i)
		}
		return fmt.Sprintf(`{"ipsets": {%s"ipset:%d": [%q]}, "grants": [%s]}`, sets.String(), deep, last, rules.String())
	}
	for last, want := range map[string]AllowAllState{"192.0.2.0/24": AllowAllNotFound, "*": AllowAllUnclear, "ipset:0": AllowAllUnclear} {
		got := make(chan AllowAllState, 1)
		go func() {
			f, err := Parse([]byte(nested(last)))
			if err != nil {
				t.Error(err)
				got <- ""
				return
			}
			got <- f.AllowAll().State
		}()
		select {
		case state := <-got:
			if state != want {
				t.Errorf("ending in %s: %s, want %s", last, state, want)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("ending in %s: still reading after 20 seconds", last)
		}
	}
}
