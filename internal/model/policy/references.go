package policy

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Kind is what a reference names.
type Kind string

// Kinds of reference.
const (
	User      Kind = "user"      // alice@example.com, or alice@ for a domain-less login
	Group     Kind = "group"     // group:eng
	Tag       Kind = "tag"       // tag:prod
	Autogroup Kind = "autogroup" // autogroup:member
	Host      Kind = "host"      // a name from the hosts section
	IPSet     Kind = "ipset"     // ipset:office
	Address   Kind = "address"   // an IP address, prefix or range
	Wildcard  Kind = "wildcard"  // *
	Other     Kind = "other"     // anything else, such as a service: or a posture
)

// Ref is one place in the policy that names a user, group, tag, host or
// address: where the rewrites in 0014 have to look.
type Ref struct {
	// Pointer is where the string is, in the file's own spelling.
	Pointer string
	// Value is the name, without any :port.
	Value string
	Kind  Kind
	// Role says what the place is for: src, dst, via, owner, member,
	// approver, target, recorder, test-src, broadcast, external, defines
	// (a group or tag's own name, as a key), payload (a string inside an
	// application's payload, which tailsuite doesn't interpret, without any
	// :port) or payload-key (a key there, whose pointer is its value).
	Role string
}

// References lists every reference in the policy, in a stable order: every
// place Tailscale's policy reference lets a user, group or tag appear, the
// names that define groups and tags, and, inside application payloads,
// which tailsuite carries without interpreting, every string shaped like
// a user, group, tag or autogroup (role "payload").
//
// Not covered: SSH logins (`users`), which are host accounts, and whose
// localpart:*@domain form 0016 refuses; and two kinds of place that are in
// Unknown, which makes 0014 refuse an identity rewrite: inside keys the
// typed copy doesn't understand, and under a key whose exact name is
// written twice, which no pointer can address.
func (f *File) References() []Ref {
	var refs []Ref
	add := func(canonical, value, role string) {
		ptr, ok := f.FilePointer(canonical)
		if !ok {
			return // the field's absent from the file
		}
		refs = append(refs, Ref{Pointer: ptr, Value: value, Kind: KindOf(value, f.Policy.Hosts), Role: role})
	}
	list := func(base string, values []string, role string, hostPort bool) {
		for i, v := range values {
			if hostPort {
				v = stripPort(v)
			}
			add(base+"/"+strconv.Itoa(i), v, role)
		}
	}
	payload := func(base string, caps AppCaps) {
		for _, name := range sortedKeys(caps) {
			for j, raw := range caps[name] {
				var v any
				if json.Unmarshal(raw, &v) != nil {
					continue
				}
				walkStrings(v, base+"/"+escape(name)+"/"+strconv.Itoa(j), func(ptr, s string, isKey bool) {
					value := portSuffix.ReplaceAllString(s, "")
					switch KindOf(value, nil) {
					case User, Group, Tag, Autogroup:
						role := "payload"
						if isKey {
							role = "payload-key" // the pointer is the key's value
						}
						add(ptr, value, role)
					}
				})
			}
		}
	}
	p := &f.Policy
	for i, r := range p.ACLs {
		b := "/acls/" + strconv.Itoa(i)
		list(b+"/src", r.Src, "src", false)
		list(b+"/users", r.Users, "src", false)
		list(b+"/dst", r.Dst, "dst", true)
		list(b+"/ports", r.Ports, "dst", true)
	}
	for i, r := range p.Grants {
		b := "/grants/" + strconv.Itoa(i)
		list(b+"/src", r.Src, "src", false)
		list(b+"/dst", r.Dst, "dst", false)
		list(b+"/via", r.Via, "via", false)
		payload(b+"/app", r.App)
	}
	for i, r := range p.SSH {
		b := "/ssh/" + strconv.Itoa(i)
		list(b+"/src", r.Src, "src", false)
		list(b+"/dst", r.Dst, "dst", false)
		list(b+"/recorder", r.Recorder, "recorder", false)
	}
	for _, name := range sortedKeys(p.Groups) {
		add("/groups/"+escape(name), name, "defines")
		list("/groups/"+escape(name), p.Groups[name], "member", false)
	}
	for _, tag := range sortedKeys(p.TagOwners) {
		add("/tagOwners/"+escape(tag), tag, "defines")
		list("/tagOwners/"+escape(tag), p.TagOwners[tag], "owner", false)
	}
	for _, route := range sortedKeys(p.AutoApprovers.Routes) {
		list("/autoApprovers/routes/"+escape(route), p.AutoApprovers.Routes[route], "approver", false)
	}
	list("/autoApprovers/exitNode", p.AutoApprovers.ExitNode, "approver", false)
	for _, svc := range sortedKeys(p.AutoApprovers.Services) {
		list("/autoApprovers/services/"+escape(svc), p.AutoApprovers.Services[svc], "approver", false)
	}
	for i, a := range p.NodeAttrs {
		list("/nodeAttrs/"+strconv.Itoa(i)+"/target", a.Target, "target", false)
		payload("/nodeAttrs/"+strconv.Itoa(i)+"/app", a.App)
	}
	for i, t := range p.Tests {
		b := "/tests/" + strconv.Itoa(i)
		if t.Src != "" {
			add(b+"/src", t.Src, "test-src")
		}
		if t.User != "" {
			add(b+"/user", t.User, "test-src")
		}
		list(b+"/accept", t.Accept, "dst", true)
		list(b+"/allow", t.Allow, "dst", true)
		list(b+"/deny", t.Deny, "dst", true)
	}
	for i, t := range p.SSHTests {
		b := "/sshTests/" + strconv.Itoa(i)
		if t.Src != "" {
			add(b+"/src", t.Src, "test-src")
		}
		list(b+"/dst", t.Dst, "dst", false)
	}
	for _, name := range sortedKeys(p.AttrConfig) {
		list("/attrConfig/"+escape(name)+"/broadcastToPeers", p.AttrConfig[name].BroadcastToPeers, "broadcast", false)
	}
	for _, name := range sortedKeys(p.ExternalTailnets) {
		list("/externalTailnets/"+escape(name)+"/allowExternalReferencesTo", p.ExternalTailnets[name].AllowExternalReferencesTo, "external", false)
	}
	return refs
}

// walkStrings calls fn for every string in a decoded JSON value, values
// and object keys alike, with its pointer under base. For a key, the
// pointer is the key's value.
func walkStrings(v any, base string, fn func(ptr, s string, isKey bool)) {
	switch x := v.(type) {
	case string:
		fn(base, x, false)
	case []any:
		for i, e := range x {
			walkStrings(e, base+"/"+strconv.Itoa(i), fn)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			fn(base+"/"+escape(k), k, true)
			walkStrings(x[k], base+"/"+escape(k), fn)
		}
	}
}

// portSuffix is a :port, :* or :range list at the end of a name.
var portSuffix = regexp.MustCompile(`:(\*|[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*)$`)

// Identities is References limited to users, groups, tags and autogroups:
// what a rewrite of identities, such as users to tags (#6), has to find.
func (f *File) Identities() []Ref {
	var out []Ref
	for _, r := range f.References() {
		switch r.Kind {
		case User, Group, Tag, Autogroup:
			out = append(out, r)
		}
	}
	return out
}

// KindOf classifies a name as the policy reference does. hosts is the
// policy's hosts section, since a bare name is a host only if it's
// defined there.
func KindOf(v string, hosts map[string]string) Kind {
	switch {
	case v == "*":
		return Wildcard
	case strings.HasPrefix(v, "group:"):
		return Group
	case strings.HasPrefix(v, "tag:"):
		return Tag
	case strings.HasPrefix(v, "autogroup:"):
		return Autogroup
	case strings.HasPrefix(v, "ipset:"):
		return IPSet
	case strings.Contains(v, "@"):
		return User
	}
	if _, ok := hosts[v]; ok {
		return Host
	}
	if isAddress(v) {
		return Address
	}
	return Other
}

// plainLogin is a login as Tailscale's docs write one: alice@example.com,
// alice@github or alice@passkey.
var plainLogin = regexp.MustCompile(`^[A-Za-z0-9._%+'&=~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)

// PlainLogin says whether a name is one person's login, written in full. It's
// a list of what a login may be, not of what it may not: another name with an
// @ in it, such as user:*@example.com or alice@, is a User to KindOf, and
// could be anybody (decision 0056).
func PlainLogin(v string) bool { return plainLogin.MatchString(v) }

var (
	loginShape = regexp.MustCompile(`^[^@:\s]+@[^@\s]+$`) // not group:… or tag:…
	// oneWay adds to plainLogin what an email address may have and nothing in
	// a policy uses: other letters, and # and the like, as in the logins some
	// identity providers give guests.
	oneWay = regexp.MustCompile("^[\\p{L}\\p{M}\\p{N}.!#$%&'+/=?^_`{|}~-]+@[\\p{L}\\p{M}\\p{N}_-]+(\\.[\\p{L}\\p{M}\\p{N}_-]+)*$")
	// The names of a group, a tag and a host that are read exactly.
	plainGroup = regexp.MustCompile(`^group:[A-Za-z0-9][A-Za-z0-9._-]*$`)
	plainTag   = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9-]*$`)
	plainHost  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// LoginShaped says whether lab.yaml takes a name as a login. It's wider than
// a login that's read exactly: *@example.com is one.
func LoginShaped(v string) bool { return loginShape.MatchString(v) }

// OneWayLogin says whether a name has nothing in it that a policy could mean
// something else by, such as * or a port. That it's one person's login takes
// lab.yaml's word too: see model.Tailnet.OneLogin.
func OneWayLogin(v string) bool { return oneWay.MatchString(v) }

// PlainGroup says whether a group's name is in a form that's read exactly.
// One with a space at its end, say, could be another group's.
func PlainGroup(v string) bool { return plainGroup.MatchString(v) }

// PlainTag says whether a tag's name is in a form that's read exactly.
func PlainTag(v string) bool { return plainTag.MatchString(v) }

// PlainHost says whether a name in hosts is in a form that's read exactly: it
// couldn't be read as something else, such as * or an address.
func PlainHost(v string) bool { return plainHost.MatchString(v) && KindOf(v, nil) == Other }

func isAddress(v string) bool {
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return true
	}
	lo, hi, _ := strings.Cut(v, "-")
	_, err1 := netip.ParseAddr(lo)
	_, err2 := netip.ParseAddr(hi)
	return err1 == nil && err2 == nil
}

// FirstLast reads a range written as its first and last address, such as
// 10.20.0.10-10.20.0.20, which Tailscale's docs give only for an IP set. The two
// can be the wrong way round: that's for the caller to say.
func FirstLast(v string) (first, last netip.Addr, ok bool) {
	lo, hi, _ := strings.Cut(v, "-")
	first, err1 := netip.ParseAddr(lo)
	last, err2 := netip.ParseAddr(hi)
	ok = err1 == nil && err2 == nil && first.BitLen() == last.BitLen() && first.Zone()+last.Zone() == ""
	return first, last, ok
}

// stripPort drops a host:port entry's port, as in "tag:prod:443",
// "alice@example.com:*", "[fd7a::1]:22" or "192.0.2.0/24:80-90".
func stripPort(v string) string {
	if strings.HasPrefix(v, "[") {
		if end := strings.Index(v, "]"); end > 0 {
			return v[1:end]
		}
	}
	i := strings.LastIndex(v, ":")
	if i < 0 {
		return v
	}
	head := v[:i]
	if _, err := netip.ParseAddr(v); err == nil {
		return v // a bare IPv6 address, no port
	}
	return head
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
