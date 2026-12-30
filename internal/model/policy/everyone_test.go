package policy

import "testing"

// A name in a form Tailscale's docs give for one side of a rule is never "may
// be every device" there, so a valid policy keeps its answers. Any other text
// always is. The docs were checked on 2026-12-29.
func TestEveryone(t *testing.T) {
	const both, source, destination = "both", "source", "destination"
	f, err := Parse([]byte(`{"hosts": {"web": "100.64.0.10", "all": "0.0.0.0/0", " *": "100.64.0.1"}, "groups": {"group:eng": []}}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, side := range map[string]string{
		"alice@example.com": both, "alice@github": both, "alice@passkey": both, "user:*@example.com": both,
		"group:eng": both, "tag:db": both, "ipset:x": both, "web": both, "host:web": both, "all": both,
		"100.64.0.1": both, "100.64.0.0/10": both, "0.0.0.0/0": both, "192.0.2.0/24": both, "fd7a:115c:a1e0::1": both, "::/0": both,
		"autogroup:member": both, "autogroup:members": both, "autogroup:tagged": both, "autogroup:owner": both, "autogroup:admin": both,
		"autogroup:it-admin": both, "autogroup:network-admin": both, "autogroup:billing-admin": both, "autogroup:auditor": both,
		"autogroup:shared":   source,
		"autogroup:internet": destination, "autogroup:self": destination, "svc:web": destination, "svc:web-server": destination, "appc:example-app": destination,

		"": "", " ": "", " *": "", "* ": "", "**": "", "[*]": "", "*:*": "", "any": "", "everyone": "", "host:any": "", "host:*": "",
		"tag:*": "", "tag:db,*": "", "group:*": "", "ipset:*": "", "svc:*": "", "user:*": "", "*@example.com": "", "user:b*b@example.com": "",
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
	// None given isn't the same as an empty list, which is nobody.
	if none, empty := f.everySource(either(nil, nil)), f.everySource(either([]string{}, nil)); none != mayBeEveryone || empty != notEveryone {
		t.Errorf("no sources: %v; an empty list: %v", none, empty)
	}
}
