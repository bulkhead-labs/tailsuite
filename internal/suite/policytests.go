package suite

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// PolicyTests maps the policy's own tests and sshTests onto tailsuite's
// (0015), so every suite runs them with real traffic:
//
//   - src becomes from; each accept or deny entry (host:port) becomes one
//     test, with its to, port and expect;
//   - srcPostureAttrs becomes when;
//   - an omitted proto means TCP and UDP, as Tailscale reads it;
//   - icmp is a ping, whose port is ignored;
//   - in sshTests, each dst and each login under accept, check or deny
//     becomes one SSH test, with accept read as allow;
//   - a field in both its spellings, src and user or accept and allow, is
//     UNKNOWN: nobody says which one counts (0063).
func PolicyTests(f *policy.File) []Test {
	if f == nil {
		return nil
	}
	ptr := func(canonical string) string {
		if p, ok := f.FilePointer(canonical); ok {
			return p
		}
		return canonical
	}
	// A test's comment is its own: the entry's, or else the test
	// object's. It's never a rule's.
	comment := func(base, parent string) string {
		if c := f.Comment(ptr(base)); c != "" {
			return c
		}
		return f.Comment(ptr(parent))
	}
	// twice says that a test has a field in both its spellings, or "".
	twice := func(i int, what, field, older string) string {
		_, given := f.FilePointer(fmt.Sprintf("/tests/%d/%s", i, field))
		if _, both := f.FilePointer(fmt.Sprintf("/tests/%d/%s", i, older)); !given || !both {
			return ""
		}
		return fmt.Sprintf("it gives its %s as both %s and %s, two spellings of the same field, and Tailscale's docs don't say which one counts", what, field, older)
	}
	var out []Test
	for i, pt := range f.Policy.Tests {
		src := pt.Src
		if src == "" {
			src = pt.User // the legacy spelling
		}
		protos := protocols(pt.Proto)
		when := postureWhen(pt.SrcPostureAttrs)
		from, allowed := twice(i, "source", "src", "user"), twice(i, "allowed destinations", "accept", "allow")
		add := func(field string, entries []string, expect, unread string) {
			if f.IsNull(fmt.Sprintf("/tests/%d/%s", i, field)) || f.IsNull(fmt.Sprintf("/tests/%d", i)) {
				// Nobody says what a null asserts, for the list or the whole test,
				// so it's UNKNOWN, as a null in the list is, and never no test.
				entries = []string{""}
			}
			for j, e := range entries {
				to, port := splitHostPort(e)
				if slices.Equal(protos, []string{"icmp"}) {
					port = 0
				}
				base := fmt.Sprintf("/tests/%d/%s/%d", i, field, j)
				out = append(out, Test{
					Name:      fmt.Sprintf("policy tests[%d]: %s → %s", i, cmp.Or(src, "nobody named"), cmp.Or(e, "nobody named, in its "+field)),
					From:      src,
					To:        to,
					Port:      port,
					Expect:    expect,
					When:      when,
					Source:    SourcePolicy,
					Where:     ptr(base),
					Comment:   comment(base, fmt.Sprintf("/tests/%d", i)),
					Protocols: protos,
					Unread:    cmp.Or(from, unread),
				})
			}
		}
		add("accept", pt.Accept, Allow, allowed)
		if f.IsNull(fmt.Sprintf("/tests/%d", i)) {
			continue // one stands for it
		}
		add("allow", pt.Allow, Allow, allowed)
		add("deny", pt.Deny, Deny, "")
	}
	for i, st := range f.Policy.SSHTests {
		when := postureWhen(st.SrcPostureAttrs)
		for j, dst := range st.Dst {
			for _, set := range []struct {
				field, expect string
				logins        []string
			}{{"accept", Allow, st.Accept}, {"check", Check, st.Check}, {"deny", Deny, st.Deny}} {
				for _, login := range set.logins {
					out = append(out, Test{
						Name:      fmt.Sprintf("policy sshTests[%d]: %s → %s as %s", i, st.Src, dst, login),
						From:      st.Src,
						To:        dst,
						Port:      22,
						SSH:       login,
						Expect:    set.expect,
						When:      when,
						Source:    SourcePolicy,
						Where:     ptr(fmt.Sprintf("/sshTests/%d/dst/%d", i, j)),
						Comment:   comment(fmt.Sprintf("/sshTests/%d/dst/%d", i, j), fmt.Sprintf("/sshTests/%d", i)),
						Protocols: []string{"tcp"},
					})
				}
			}
		}
	}
	return out
}

// protocols is what a policy test's proto asserts. Omitted, Tailscale
// checks "for either TCP or UDP access". A ping is never implied.
func protocols(proto string) []string {
	switch p := strings.ToLower(proto); p {
	case "":
		return []string{"tcp", "udp"}
	case "1":
		return []string{"icmp"}
	case "6":
		return []string{"tcp"}
	case "17":
		return []string{"udp"}
	default:
		// By name, as a rule's is read: "132" is sctp.
		if name, ok := policy.ProtocolName(p); ok {
			p = name
		}
		return []string{p}
	}
}

// postureWhen carries srcPostureAttrs as conditions, keyed as written
// (node:os, custom:…), so the needs computation can see them.
func postureWhen(attrs map[string]any) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	w := map[string]string{}
	for k, v := range attrs {
		w[k] = fmt.Sprint(v)
	}
	return w
}

// splitHostPort splits a test entry, host:port, as an ACL's destination is
// split. A port that isn't one number as Tailscale's docs write it, such as *,
// a range or 022, is 0: such a test can't be probed, and is UNKNOWN.
func splitHostPort(e string) (string, int) {
	host, ports := policy.CutPorts(e)
	port, err := strconv.Atoi(ports)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != ports {
		return host, 0
	}
	return host, port
}
