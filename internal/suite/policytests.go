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
//     UNKNOWN: nobody says which one counts (0063);
//   - one that says too little, such as a null list, no destination or an empty
//     login, is UNKNOWN too, and never no test or another one (0065);
//   - the same entry twice in a list is one test, and one in two lists is two,
//     each with its list in its name.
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
	var lists []string // the list each came from, or ""
	put := func(list string, t Test) { out, lists = append(out, t), append(lists, list) }
	for i, pt := range f.Policy.Tests {
		at, before := fmt.Sprintf("/tests/%d", i), len(out)
		src := pt.Src
		if src == "" {
			src = pt.User // the legacy spelling
		}
		protos := protocols(pt.Proto)
		when := postureWhen(pt.SrcPostureAttrs)
		from, allowed := twice(i, "source", "src", "user"), twice(i, "allowed destinations", "accept", "allow")
		add := func(field string, entries []string, expect, unread string) {
			null := ""
			if f.IsNull(at + "/" + field) {
				// Nobody says what a null asserts, so it's UNKNOWN, and never no test.
				entries, null = []string{""}, "its "+field+" is null, so nobody can say which destinations it's about"
			}
			for j, e := range entries {
				if slices.Index(entries, e) < j {
					continue // the same test again
				}
				to, port := splitHostPort(e)
				if slices.Equal(protos, []string{"icmp"}) {
					port = 0
				}
				base := fmt.Sprintf("%s/%s/%d", at, field, j)
				put(field, Test{
					Name:      fmt.Sprintf("policy tests[%d]: %s → %s", i, cmp.Or(src, nobody), cmp.Or(e, nobody+inList(field))),
					From:      src,
					To:        to,
					Port:      port,
					Expect:    expect,
					When:      when,
					Source:    SourcePolicy,
					Where:     ptr(base),
					Comment:   comment(base, at),
					Protocols: protos,
					Unread:    cmp.Or(unreadAs(CauseTwoSpellings, cmp.Or(from, unread)), unreadAs(CauseIncomplete, null)),
				})
			}
		}
		add("accept", pt.Accept, Allow, allowed)
		add("allow", pt.Allow, Allow, allowed)
		add("deny", pt.Deny, Deny, "")
		if len(out) == before {
			why := "it has no accept or deny, or only empty ones, so it asserts nothing"
			if f.IsNull(at) {
				why = "it's null, so it asserts nothing"
			}
			put("", Test{
				Name: fmt.Sprintf("policy tests[%d]: %s → %s", i, cmp.Or(src, nobody), nobody), From: src, Expect: Allow, When: when,
				Source: SourcePolicy, Where: ptr(at), Comment: comment(at, at), Protocols: protos,
				Unread: unreadAs(CauseIncomplete, why),
			})
		}
	}
	for i, st := range f.Policy.SSHTests {
		at, before := fmt.Sprintf("/sshTests/%d", i), len(out)
		when := postureWhen(st.SrcPostureAttrs)
		// add makes the test of one login. why says it's not a login that anybody
		// could try, or "".
		add := func(list, expect, where, dst, login, why string) {
			put(list, Test{
				Name:      fmt.Sprintf("policy sshTests[%d]: %s → %s as %s", i, cmp.Or(st.Src, nobody), cmp.Or(dst, nobody), cmp.Or(login, nobody+inList(list))),
				From:      st.Src,
				To:        dst,
				Port:      22,
				SSH:       login,
				Expect:    expect,
				When:      when,
				Source:    SourcePolicy,
				Where:     ptr(where),
				Comment:   comment(where, at),
				Protocols: []string{"tcp"},
				Unread:    unreadAs(CauseIncomplete, why),
			})
		}
		for j, dst := range st.Dst {
			if slices.Index(st.Dst, dst) < j {
				continue
			}
			where := fmt.Sprintf("%s/dst/%d", at, j)
			for _, set := range []struct {
				field, expect string
				logins        []string
			}{{"accept", Allow, st.Accept}, {"check", Check, st.Check}, {"deny", Deny, st.Deny}} {
				if f.IsNull(at + "/" + set.field) {
					add(set.field, set.expect, where, dst, "", "its "+set.field+" is null, so nobody can say which logins it's about")
				}
				for k, login := range set.logins {
					switch {
					case slices.Index(set.logins, login) < k: // the same test again
					case strings.TrimSpace(login) == "":
						// Without a login it would be a test of port 22 alone.
						add(set.field, set.expect, where, dst, "", "its "+set.field+" has an empty login or a null, so nobody can say whose login it's about")
					default:
						add(set.field, set.expect, where, dst, login, "")
					}
				}
			}
		}
		if len(out) == before {
			why := "it has no accept, check or deny, or only empty ones, so it asserts nothing"
			switch {
			case f.IsNull(at):
				why = "it's null, so it asserts nothing"
			case len(st.Dst) == 0:
				why = "it has no dst, or an empty one, so it asserts nothing"
			}
			add("", Allow, at, "", "", why)
		}
	}
	ownNames(out, lists)
	return out
}

// nobody stands in a test's name for a name the policy leaves empty.
const nobody = "nobody named"

func inList(list string) string {
	if list == "" {
		return ""
	}
	return ", in its " + list
}

// unreadAs is why a test can't be read, with its cause, or nothing for no why.
func unreadAs(cause, why string) Unread {
	if why == "" {
		return Unread{}
	}
	return Unread{Cause: cause, Why: why}
}

// ownNames gives each test a name of its own, since a name taken twice stops the
// suite. Two that differ only in their list, one in accept and one in deny, say
// which they're in; the others keep the name they've always had.
func ownNames(tests []Test, lists []string) {
	count, taken := map[string]int{}, map[string]bool{}
	for _, t := range tests {
		count[t.Name]++
	}
	for i := range tests {
		t := &tests[i]
		if in := inList(lists[i]); count[t.Name] > 1 && !strings.HasSuffix(t.Name, in) {
			t.Name += in
		}
		name := t.Name
		for n := 2; taken[t.Name]; n++ {
			t.Name = fmt.Sprintf("%s (%d)", name, n)
		}
		taken[t.Name] = true
	}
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
