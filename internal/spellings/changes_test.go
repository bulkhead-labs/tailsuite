package spellings

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// kind picks the changes made to a value.
type kind int

const (
	login kind = iota
	group
	tag
	host
	address
	addresses  // a prefix
	subnet     // a prefix outside the tailnet
	lanAddress // an address or a prefix that has the lab's machine in it
	wildcard
	dangerAll
	autogroup
	grantPorts
	aclPorts
	proto
	word
	account
	everybody // where a text that could mean every device has no place
)

// change is one odd spelling: what it does to a part's policy, and how a
// failure names it, as JSON.
type change struct {
	says string
	in   func(policy string) string
}

// spelled puts a text where the part's value goes.
func spelled(text string) change {
	b, _ := json.Marshal(text) // text never fails
	quoted := string(b)
	return change{quoted, func(policy string) string { return strings.ReplaceAll(policy, "§", quoted[1:len(quoted)-1]) }}
}

var (
	entry = `"[^"§]*§[^"]*"` // the string the value is in, which may have a port too
	list  = `\[(` + entry + `)\]`
	null  = change{"null", replacing(entry, "null")}
	// A list with only the value in it, and a field with only that.
	nullList = change{"null for the list", replacing(list, "null")}
	nobody   = change{"an empty list", replacing(list, "[]")}
	leftOut  = change{"the field left out", replacing(`, "[^"]*": (\[`+entry+`\]|`+entry+`)|"[^"]*": (\[`+entry+`\]|`+entry+`)(, )?`, "")}
)

func replacing(pattern, with string) func(string) string {
	re := regexp.MustCompile(pattern)
	return func(policy string) string { return re.ReplaceAllLiteralString(policy, with) }
}

// seat is where a value is tried: alone, as its part has it, or in one list with
// another valid entry. A reader that adds up what a list's entries open, or
// stops at the first it knows, can be right about each of two and wrong about
// both.
type seat struct {
	beside string // the other entry, as JSON
	first  bool   // whether that one comes first
}

func (s seat) String() string {
	if s.first {
		return " after " + s.beside
	}
	return " before " + s.beside
}

var listOfOne = regexp.MustCompile(list)

// in puts the other entry in the list.
func (s seat) in(policy string) string {
	switch {
	case s.beside == "":
		return policy
	case s.first:
		return listOfOne.ReplaceAllString(policy, "["+s.beside+", $1]")
	}
	return listOfOne.ReplaceAllString(policy, "[$1, "+s.beside+"]")
}

// without leaves only the other entry.
func (s seat) without(policy string) string {
	return listOfOne.ReplaceAllLiteralString(policy, "["+s.beside+"]")
}

// seats are where one value of a part is tried. In a list it's beside another
// valid value, on both sides of it, beside the plain one, and, where the
// entries have ports of their own, beside the plain one on another port. The
// last is what a reader that adds entries up can get wrong.
func seats(p part, v value) []seat {
	out := []seat{{}}
	found := listOfOne.FindStringSubmatch(p.policy)
	if found == nil {
		return out
	}
	with := func(text string) string { return strings.ReplaceAll(found[1], "§", text) }
	if v.gone != "" {
		out = append(out, seat{with(v.gone), true}, seat{with(v.gone), false})
	}
	out = append(out, seat{with(v.plain), false})
	switch {
	case strings.HasSuffix(found[1], `§:*"`):
		out = append(out, seat{`"` + v.plain + `:22"`, true})
	case strings.HasSuffix(found[1], `§:22"`):
		out = append(out, seat{`"` + v.plain + `:9"`, true})
	}
	return out
}

// changes are every odd spelling tried for one value of a part. None is how
// Tailscale's docs write the plain one there. A change that's read as the plain
// spelling all the same is in the part's same, with why that's right.
func changes(p part, v value) []change {
	var out []change
	for _, text := range append(oddForms(v.kind, v.plain), p.odd...) {
		out = append(out, spelled(text))
	}
	if strings.Contains(p.policy, `§":`) {
		return out // a key can't be null
	}
	out = append(out, null)
	if nullList.in(p.policy) != p.policy {
		out = append(out, nullList)
	}
	if p.required {
		out = append(out, leftOut)
	}
	return out
}

// oddForms are written by hand, so that they never ask tailsuite's own readers
// what's odd.
func oddForms(k kind, v string) []string {
	if k == everybody {
		return []string{"", " ", " *", "* ", "\t*", "[*]", "'*'", "*,", "**", "*:*", "*@*", "any", "all", "everyone", "autogroup:*", "autogroup:everyone", "group:*", "tag:*", "host:*", "ipset:*", "0.0.0.0/00"}
	}
	upper := strings.ToUpper(v)
	first := strings.ToUpper(v[:1]) + v[1:]
	// The name after a prefix such as group:, in another case.
	name := v
	if i := strings.IndexByte(v, ':'); i >= 0 {
		name = v[:i+1] + strings.ToUpper(v[i+1:i+2]) + v[i+2:]
	}
	out := []string{"", " " + v, v + " ", "\t" + v, v + "\u00a0", "[" + v + "]", "'" + v + "'", v + ",", v + ";", "!" + v}
	switch k {
	case login:
		out = append(out, first, upper, "user:"+v, "user:*@example.com", "*@example.com", "@example.com", "alice@", v+".", v+":22", "mailto:"+v, "localpart:*@example.com", "<"+v+">")
	case group:
		out = append(out, first, upper, name, v+"@example.com", "group: eng", "group:*", "group:", v+":22")
	case tag:
		out = append(out, first, upper, name, v+"@example.com", "tag: "+v[len("tag:"):], "tag:*", "tag:", v+":22", v+"*")
	case host:
		out = append(out, first, upper, v+".", v+":22", v+"/32", "host:"+v, v+"*")
	case address:
		last := v[strings.LastIndexByte(v, '.')+1:]
		out = append(out, "100.064.0."+last, v+"/10", v+"/", v+"/33", v+":22", v+"-"+v, "::ffff:"+v, strings.ReplaceAll(v, ".", ","), "100.64.0", "100.64.*", "ip:"+v)
	case addresses:
		out = append(out, "100.64.0.0/010", "100.64.0.0-100.127.255.255", "100.64.0.5/10", "100.64.0.0/24", "100.64/10", "::ffff:100.64.0.0/106")
	case subnet:
		out = append(out, "192.0.2.0/024", "192.0.2.0-192.0.2.255", "192.0.2.5/24", "192.0.2/24", "192.0.2.*", "::ffff:192.0.2.0/120", v+"%eth0", v+":22", "*", "any")
	case lanAddress:
		out = append(out, "10.20.0.0/024", "10.20.0.0-10.20.0.255", "10.20.0.10-10.20.0.20", "10.20.0.5/24", "10.20.0.5/8", "10.20.0/24", "10.20.0.*", "10.20.0", "::ffff:10.20.0.15", "::ffff:10.20.0.0/120", v+"%eth0", v+":22", "any")
	case wildcard:
		out = append(out, "**", "*:*", "any", "all", "everyone", "autogroup:*", "0.0.0.0/00")
	case dangerAll:
		out = append(out, name, first, "autogroup:danger_all", "danger-all")
	case autogroup:
		out = append(out, first, upper, name, v+"s", strings.TrimPrefix(v, "autogroup:"), "autogroup: "+v[len("autogroup:"):])
	case grantPorts:
		out = append(out, "22,443", "tcp:22,443", "TCP:22", "Tcp:22", "06:22", "tcp:022", "tcp:+22", "tcp:22-", "tcp:22--90", "tcp:20-22,80", "tcp/22", "22/tcp", "ssh", "tcp: 22", "tcp:0-90", "*:22")
	case aclPorts:
		out = append(out, "022", "+22", "22-", "22, 443", "0-90", "ssh", "*,22", "22--90")
	case proto:
		out = append(out, "TCP", "Tcp", "06", "tcp,udp", "tcp/udp", "*", "any")
	case account:
		// Never nonroot, any or all: each could be an account's name.
		out = append(out, first, upper, "*", v+"*", "0", "user:root", "root:root", "root@example.com", "autogroup:*", "autogroup:root", "autogroup:Nonroot", "autogroup:nonroots", "autogroup: nonroot", "localpart:*@example.com")
	case word:
		out = append(out, first, upper, v+"*", "*")
	}
	return out
}

// Each change does what it says to a part's policy, whatever is beside it.
func TestChanges(t *testing.T) {
	for _, c := range []struct {
		change       change
		policy, want string
	}{
		{spelled("a\t\"b"), `{"src": ["§"], "n": 1}`, `{"src": ["a\t\"b"], "n": 1}`},
		{null, `{"src": ["§"], "dst": ["tag:a:22"]}`, `{"src": [null], "dst": ["tag:a:22"]}`},
		{null, `{"dst": ["§:22"]}`, `{"dst": [null]}`},
		{null, `{"hosts": {"web": "§"}}`, `{"hosts": {"web": null}}`},
		{nullList, `{"src": ["a"], "dst": ["tag:a:§"]}`, `{"src": ["a"], "dst": null}`},
		{nobody, `{"src": ["§"], "dst": ["a"]}`, `{"src": [], "dst": ["a"]}`},
		{leftOut, `{"src": ["§"], "dst": ["a"]}`, `{"dst": ["a"]}`},
		{leftOut, `{"src": ["a"], "dst": ["§:22"]}`, `{"src": ["a"]}`},
		{leftOut, `{"action": "§", "src": ["a"]}`, `{"src": ["a"]}`},
		{leftOut, `{"groups": {"group:eng": ["§"]}}`, `{"groups": {}}`},
	} {
		if got := c.change.in(c.policy); got != c.want {
			t.Errorf("%s in %s: %s, want %s", c.change.says, c.policy, got, c.want)
		}
	}
}

// A value in a list is tried beside every kind of valid entry, and one that's
// in none is tried alone.
func TestSeats(t *testing.T) {
	both := value{plain: "*", gone: "tag:db"}
	for _, c := range []struct {
		policy string
		v      value
		want   []string
	}{
		{`{"src": ["§"], "dst": ["a"]}`, both, []string{`{"src": ["§"], "dst": ["a"]}`,
			`{"src": ["tag:db", "§"], "dst": ["a"]}`, `{"src": ["§", "tag:db"], "dst": ["a"]}`, `{"src": ["§", "*"], "dst": ["a"]}`}},
		{`{"dst": ["§:*"]}`, both, []string{`{"dst": ["§:*"]}`, `{"dst": ["tag:db:*", "§:*"]}`, `{"dst": ["§:*", "tag:db:*"]}`, `{"dst": ["§:*", "*:*"]}`, `{"dst": ["*:22", "§:*"]}`}},
		{`{"dst": ["§:22"]}`, value{plain: "*"}, []string{`{"dst": ["§:22"]}`, `{"dst": ["§:22", "*:22"]}`, `{"dst": ["*:9", "§:22"]}`}},
		{`{"dst": ["tag:a:§"]}`, value{plain: "22"}, []string{`{"dst": ["tag:a:§"]}`, `{"dst": ["tag:a:§", "tag:a:22"]}`}},
		{`{"hosts": {"web": "§"}}`, both, []string{`{"hosts": {"web": "§"}}`}},
		{`{"groups": {"§": ["a"]}}`, both, []string{`{"groups": {"§": ["a"]}}`}},
	} {
		var got []string
		for _, s := range seats(part{policy: c.policy}, c.v) {
			got = append(got, s.in(c.policy))
			if want := strings.Replace(strings.Replace(s.in(c.policy), `"§:*", `, "", 1), `, "§:*"`, "", 1); s.beside != "" && strings.Contains(c.policy, `"§:*"`) && s.without(c.policy) != want {
				t.Errorf("%s without the value: %s, want %s", s.in(c.policy), s.without(c.policy), want)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.policy, got, c.want)
		}
	}
}
