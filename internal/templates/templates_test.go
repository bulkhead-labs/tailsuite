package templates

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestNames(t *testing.T) {
	if got, want := Names(), []string{"startup", "wide-open"}; !slices.Equal(got, want) {
		t.Errorf("Names() = %q, want %q", got, want)
	}
}

var (
	login = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+`)
	ipv4  = regexp.MustCompile(`\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b`)
	ipv6  = regexp.MustCompile(`(?i)[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*`)
)

// documentation are the ranges reserved for examples (RFC 5737, 3849 and
// 9637), which nobody's network uses.
var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

// notSynthetic lists the logins and addresses in a file that could be
// somebody's: a login outside example.com, or an address outside the
// documentation ranges.
func notSynthetic(b []byte) []string {
	var out []string
	for _, l := range login.FindAllString(string(b), -1) {
		if !strings.HasSuffix(l, "@example.com") {
			out = append(out, l)
		}
	}
	for _, a := range append(ipv4.FindAllString(string(b), -1), ipv6.FindAllString(string(b), -1)...) {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			continue // not an address, such as a version or a time
		}
		if !slices.ContainsFunc(documentation, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			out = append(out, a)
		}
	}
	return out
}

// This repo is public, and a template is copied into other people's.
func TestTemplatesAreSynthetic(t *testing.T) {
	for _, name := range Names() {
		files, err := Files(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Errorf("%s has no files", name)
		}
		for p, b := range files {
			if found := notSynthetic(b); len(found) > 0 {
				t.Errorf("%s/%s has %q, which isn't synthetic", name, p, found)
			}
		}
	}
}

func TestNotSynthetic(t *testing.T) {
	const in = `alice@example.com alice@example.org bob@example.com.net
192.0.2.0/24 2001:db8::1 198.51.100.7 10.1.2.3 fd00::1 tcp:80 tag:prod:80 group:eng`
	want := []string{"alice@example.org", "bob@example.com.net", "10.1.2.3", "fd00::1"}
	if got := notSynthetic([]byte(in)); !slices.Equal(got, want) {
		t.Errorf("notSynthetic = %q, want %q", got, want)
	}
}
