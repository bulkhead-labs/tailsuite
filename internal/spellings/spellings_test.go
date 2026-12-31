package spellings

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// record explains this package to whoever meets one of its failures.
const record = "docs/decisions/0063-unreadable-is-never-nobody.md"

// part is one place in the policy. One with values is read by something, and
// every odd spelling of each value is tried there. One with none is read by
// nothing: it may only ever make tailsuite refuse.
type part struct {
	// at is the place, as leaves names it: grants.src, or "groups key" for the
	// names a section defines.
	at string
	// policy has the value at each §. A part with no values has it as written.
	policy string
	values []value
	// odd are more spellings to try, for this part alone.
	odd []string
	// required says a rule needs the field, so leaving it out is tried too.
	required bool
	// same are the changes that are read as the plain spelling, as a failure
	// spells them, each with why that's right. Every reader must agree.
	same map[string]string
	// apart is why no path depends on the part. Its paths must then stay as
	// they are, and may be proven.
	apart string
	// loginsOnly is why no network path depends on the part, where a login does.
	// Its paths must then stay as they are, and a login is judged as a path is.
	loginsOnly string
	// unseen says nothing at all depends on the values: no reader tells one
	// from another.
	unseen bool
	// could is the policy as the worst reading of an odd value would have it,
	// where the plain one shows nothing: a host for * is every device. A reader
	// that says "open" of it must be unable to tell for every odd value.
	could string

	// needs is what an engine would need to read a part with no values, or to run
	// the policy's own test that the part is in.
	needs engine.Capability
	// without is the policy without a part with no values, if that isn't an empty
	// one.
	without string
}

// value is a plain spelling, as Tailscale's docs write it.
type value struct {
	kind  kind
	plain string
	// gone is another valid spelling, which names somebody or something else. It
	// proves that a true "nobody" still reads as one. "" when there's no other.
	gone string
	// nobody says that only an empty list takes the answer away, in place of
	// gone: Funnel is allowed whoever it's for.
	nobody bool
	// needs is what the plain spelling needs of an engine, beyond grants-acls.
	needs engine.Capability
	// from and to are the path it opens on TCP 22: laptop to server when empty.
	from, to string
	// login is the account the path's login is for, root when empty.
	login string
	// unpinned is a lab whose devices have no ip:, where a range that's shorter
	// than the tailnet's can't be told.
	unpinned bool
	// mayRefuse says that an engine may refuse the whole run over the plain
	// spelling, of a part that no path depends on. Then the other valid one says
	// what the paths are there.
	mayRefuse bool
}

// carried puts an engine's answers for the other spelling in place of those for the
// plain one, when it refuses the run over that one.
func (v value) carried(plain, gone map[reader]saw) {
	for _, e := range engines {
		if !v.mayRefuse || plain[reader{paths, e.name}] != cantTell {
			continue
		}
		for r := range plain {
			if r.engine == e.name {
				plain[r] = gone[r]
			}
		}
	}
}

// partFiles are the parts by the file they're in. Each section of the policy
// has its own, so two pull requests can each add to theirs.
var partFiles = map[string][]part{
	"parts_rules_test.go":     ruleParts,
	"parts_names_test.go":     nameParts,
	"parts_nodeattrs_test.go": nodeAttrParts,
	"parts_tests_test.go":     testParts,
	"parts_ssh_test.go":       sshParts,
	"parts_routes_test.go":    routeParts,
	"parts_exitnodes_test.go": exitNodeParts,
	"parts_unread_test.go":    unreadParts,
}

// eachPart gives every part with the path of its file.
func eachPart(do func(file string, p part)) {
	for _, file := range slices.Sorted(maps.Keys(partFiles)) {
		for _, p := range partFiles[file] {
			do("internal/spellings/"+file, p)
		}
	}
}

// notForms are the capabilities no form in the policy needs, and why.
var notForms = map[engine.Capability]string{
	engine.GrantsACLs:        "every rule needs it, whatever its forms, and each part of a rule is here by its own name",
	engine.UsersGroups:       "both engines read every login and group, so no value could show it refused; their spellings are tried in every part that takes one",
	engine.CompiledFilter:    "it's a way to look at a lab's nodes, and reads no policy",
	engine.IPv6Routes:        "lab.yaml says which LAN has IPv6 addresses. An IPv6 range in a rule opens no IPv4 path, so it needs nothing",
	engine.OverlappingRoutes: "lab.yaml and tofu/ say which routes are on, and so whether two devices have one to the same machine",
	engine.PolicyTests:       "the engines leave tests out, and tailsuite runs them itself: the parts under tests are read by the \"" + policyTests + "\" reader",
}

// judge says whether a reader may answer got for an odd spelling, given its
// answers for the plain one and for one that names somebody else, or for what's
// beside it alone. A path's answer is a result, so an odd spelling there may
// only be "can't tell", unless settled says that something else opens the path:
// then it stays as it was. For another reader, what something else opens stays
// open, or can't be told. One that shows nothing of the plain spelling may show
// nothing of an odd one, and never more.
func judge(r reader, settled bool, plain, gone, got saw) bool {
	switch {
	case got == cantTell:
		return true
	case r.judgesPaths():
		return settled && got == plain
	case plain == open && gone == open:
		return got == open
	}
	return plain != open && got != open
}

// settles says whether an entry beside an odd one still opens a path. It does
// where the lab runs and it names the pair by itself. An odd port or protocol
// refuses the run whatever is beside it (0055), and the planner looks at no
// port, so its answer for the entry alone would say nothing.
func settles(k kind, alone saw) bool {
	return alone == open && k != grantPorts && k != aclPorts && k != proto
}

func TestJudge(t *testing.T) {
	path, login, check := reader{paths, "headscale"}, reader{sshLogins, "headscale"}, reader{"baseline: Funnel", "headscale"}
	for _, c := range []struct {
		name             string
		r                reader
		settled          bool
		plain, gone, got saw
		want             bool
	}{
		{"a path nobody can tell", path, false, open, nothing, cantTell, true},
		{"a path closed by an odd spelling", path, false, open, nothing, nothing, false},
		{"a path opened by one", path, false, open, nothing, open, false},
		{"a login closed by one", login, false, open, nothing, nothing, false},
		{"a login opened by one", login, false, open, nothing, open, false},
		{"a path closed, where the engine refuses the plain spelling", path, false, cantTell, nothing, nothing, false},
		{"a path no part changes, as it was", path, true, open, open, open, true},
		{"a path no part changes, changed", path, true, open, open, nothing, false},
		{"a check nobody can tell", check, false, open, nothing, cantTell, true},
		{"a check that's clean", check, false, open, nothing, nothing, false},
		{"a check that takes the odd spelling for the plain one", check, false, open, nothing, open, false},
		{"a check that's clean, where no path is read", check, true, open, nothing, nothing, false},
		{"a check the value never shows in", check, false, nothing, nothing, nothing, true},
		{"a check that something else settles", check, false, open, open, open, true},
		{"a check that's clean, where something else is a finding", check, false, open, open, nothing, false},
		{"a check that shows an odd spelling, and not the plain one", check, false, nothing, nothing, open, false},
		{"a path another entry opens", path, true, open, open, open, true},
		{"a path another entry opens, closed", path, true, open, open, nothing, false},
		{"a path opened by an odd port, where the planner looks at none", path, false, open, open, open, false},
	} {
		if got := judge(c.r, c.settled, c.plain, c.gone, c.got); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A policy form nobody can read is REFUSED, "can't tell" or an error to
// everything that reads it, and never closed, "no rule" or clean (0063). Beside
// a valid value in the same list, it neither hides what that one opens nor adds
// to it.
func TestSpellings(t *testing.T) {
	type place struct{ file, at, says string }
	var mu sync.Mutex
	told := map[reader]bool{} // readers some value shows in
	used := map[place]bool{}  // entries of a part's same
	tried, count := 0, 0
	t.Run("parts", func(t *testing.T) {
		eachPart(func(file string, p part) {
			count++
			for _, v := range p.values {
				t.Run(p.at+" "+v.plain, func(t *testing.T) {
					t.Parallel()
					r := try(t, file, p, v)
					mu.Lock()
					defer mu.Unlock()
					tried += r.tried
					for _, by := range r.told {
						told[by] = true
					}
					for _, says := range r.used {
						used[place{file, p.at, says}] = true
					}
				})
			}
		})
	})
	eachPart(func(file string, p part) {
		for says, why := range p.same {
			if !used[place{file, p.at, says}] || why == "" {
				t.Errorf("%s: %s: %s is in same, and is no change that's tried, or has no reason", file, p.at, says)
			}
		}
	})
	checkReaders(t, told)
	t.Logf("%d parts, %d changes", count, tried)
}

// result is what came of trying one value, beside its failures.
type result struct {
	told  []reader // it shows in these
	used  []string // the changes that are in the part's same
	tried int
}

// try makes every change to one value of a part, in every seat.
func try(t *testing.T, file string, p part, v value) result {
	t.Helper()
	var out result
	where := fmt.Sprintf("%s: %s, for %s", file, p.at, v.plain)
	ask := func(policy string) map[reader]saw { return answers(t, whole(t, policy), v) }
	other := spelled(v.gone)
	if v.nobody {
		other = nobody
	}
	plainPolicy := spelled(v.plain).in(p.policy)
	plain, gone := ask(plainPolicy), ask(other.in(p.policy))
	v.carried(plain, gone)
	checkPlain(t, where, p, v, plain)
	var could map[reader]saw
	if p.could != "" {
		could = ask(p.could)
	}
	seen := false
	for r := range plain {
		if plain[r] != gone[r] || could != nil && plain[r] != could[r] {
			seen = true
		}
		if plain[r] == open && gone[r] != open {
			out.told = append(out.told, r)
		}
	}
	switch {
	case !seen && !p.unseen:
		t.Errorf("%s: no reader tells it from %q, so its spellings test nothing. Give it a policy where it matters (%s)", where, v.gone, record)
	case seen && p.unseen:
		t.Errorf("%s: a reader tells it from %q, so something reads it now. Take unseen off the part (%s)", where, v.gone, record)
	}

	for _, s := range seats(p, v) {
		where, full, base := where, plain, gone
		if s.beside != "" {
			where += s.String()
			full, base = ask(spelled(v.plain).in(s.in(p.policy))), ask(s.without(p.policy))
			v.carried(full, base)
			for r := range full {
				if base[r] == open {
					full[r] = open // two alike can be one too many: a suite takes a test once
				}
			}
		}
		wrong := map[string][]string{}
		for _, c := range changes(p, v) {
			odd := c.in(s.in(p.policy))
			switch {
			case s.beside != "" && strings.Contains(odd, "§"):
				continue // it's for a list with nothing else in it
			case odd == plainPolicy:
				t.Errorf("%s: the change %s changes nothing", where, c.says)
				continue
			}
			out.tried++
			got := ask(odd)
			if _, ok := p.same[c.says]; ok {
				out.used = append(out.used, c.says)
				if !maps.Equal(got, full) {
					t.Errorf("%s: %s is in the part's same, and isn't read as the plain spelling: %v, not %v", where, c.says, got, full)
				}
				continue
			}
			for r, is := range got {
				most := full[r]
				if !r.judgesPaths() && could[r] == open {
					most = open
				}
				settled := p.apart != "" || p.loginsOnly != "" && r.name == paths || s.beside != "" && settles(v.kind, base[r])
				if !judge(r, settled, most, base[r], is) {
					key := fmt.Sprintf("%s says %q", r, is)
					wrong[key] = append(wrong[key], c.says)
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(wrong)) {
			t.Errorf("%s: %s of a form tailsuite can't read: %s. Make that reader say it can't tell. If Tailscale's docs give the form, or it can only mean the plain one, put it in the part's same in %s, with why (%s)",
				where, key, strings.Join(wrong[key], ", "), file, record)
		}
	}
	return out
}

// checkPlain is the positive control: the plain spelling opens its path, and a
// login over it, on every engine that can do them, and is refused on the others.
// Where no path or login depends on the part, no engine has to do anything with
// it.
func checkPlain(t *testing.T, where string, p part, v value, plain map[reader]saw) {
	t.Helper()
	if plain == nil {
		t.Errorf("%s: the plain policy doesn't parse", where)
	}
	for _, e := range engines {
		e = e.asked(v.to)
		want := map[string]saw{paths: open, sshLogins: open}
		if p.apart == "" && p.loginsOnly == "" && e.refused(v.needs) {
			want[paths] = cantTell
		}
		if p.apart == "" && e.refused(v.needs) || e.refused(engine.SSH) {
			want[sshLogins] = cantTell
		}
		if v.to == machine || v.to == internet {
			delete(want, sshLogins) // nobody logs in there
		}
		if p.apart != "" && !p.unseen {
			want[policyTests] = open
			if e.refused(p.needs) {
				want[policyTests] = cantTell
			}
		}
		for name, want := range want {
			if r := (reader{name, e.name}); plain[r] != want {
				t.Errorf("%s: %s says %q of the plain spelling, want %q", where, r, plain[r], want)
			}
		}
	}
}

// checkReaders is the readers' own control: each has shown an open answer that
// another valid spelling takes away. One that never does would pass anything.
func checkReaders(t *testing.T, told map[reader]bool) {
	t.Helper()
	pack := answers(t, whole(t, `{}`), value{})
	for r := range pack {
		ssh := r.name == sshLogins && slices.ContainsFunc(engines, func(e labEngine) bool { return e.name == r.engine && e.refused(engine.SSH) })
		if !told[r] && !ssh {
			t.Errorf("no value of any part shows in %s, so it tests nothing (%s)", r, record)
		}
	}
}

// Everything tailsuite could read of a policy has a part here: every field of
// the parsed policy, and every capability an engine has a row for. A part
// with no values must really be read by nothing.
func TestEveryPartIsRegistered(t *testing.T) {
	registered, needed := map[string]bool{}, map[engine.Capability]bool{}
	fields := leaves(reflect.TypeFor[policy.Policy](), "")
	eachPart(func(file string, p part) {
		needed[p.needs] = true
		for _, v := range p.values {
			needed[v.needs] = true
		}
		found := false
		for _, f := range fields {
			// A part with no values speaks for all that's under it.
			if f == p.at || p.values == nil && (strings.HasPrefix(f, p.at+".") || f == p.at+" key") {
				registered[f], found = true, true
			}
		}
		if !found {
			t.Errorf("%s: the policy has no %s", file, p.at)
		}
		if p.values == nil {
			checkUnread(t, file, p)
		}
	})
	for _, f := range fields {
		if !registered[f] {
			t.Errorf("the policy has %s, and no part is registered for it. Add one to the file for its section in internal/spellings: with values if anything reads it, and with none if nothing does (%s)", f, record)
		}
	}
	for _, e := range engines {
		for _, row := range e.caps {
			if !needed[row.Capability] && notForms[row.Capability] == "" {
				t.Errorf("%s has a row for %s, and no part in internal/spellings needs it. Add the part of the policy that does, or say in notForms, in spellings_test.go, why none could (%s)", e.name, row.Capability, record)
			}
		}
	}
}

// checkUnread proves that nothing reads a part with no values: the engines
// refuse it, and no reader's answer but "can't tell" depends on it.
func checkUnread(t *testing.T, file string, p part) {
	t.Helper()
	const how = "Give the part values in %s, so that its odd spellings are tried (%s)"
	if (p.needs == "") == (p.apart == "") {
		t.Errorf("%s: %s has no values, so it needs either the capability it's refused for, or why no path depends on it", file, p.at)
	}
	for _, e := range engines {
		if s := e.caps.Support(p.needs); p.needs != "" && !e.refused(p.needs) {
			t.Errorf("%s is %s on %s, so what %s says is read there. "+how, p.needs, s, e.name, p.at, file, record)
		}
	}
	without := p.without
	if without == "" {
		without = `{}`
	}
	with, base := answers(t, whole(t, p.policy), value{}), answers(t, whole(t, without), value{})
	if with == nil {
		t.Errorf("%s: %s: the policy doesn't parse", file, p.at)
	}
	for r, s := range with {
		if s != cantTell && s != base[r] {
			t.Errorf("%s says %q with %s, and %q without it, so it reads it. "+how, r, s, p.at, base[r], file, record)
		}
	}
}

// leaves are the names of every field in the parsed policy that holds a value,
// and of every map's keys, such as "groups key".
func leaves(t reflect.Type, at string) []string {
	if t == reflect.TypeFor[json.RawMessage]() {
		return []string{at}
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice:
		return leaves(t.Elem(), at)
	case reflect.Map:
		return append([]string{at + " key"}, leaves(t.Elem(), at)...)
	case reflect.Struct:
		var out []string
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" {
				name = f.Name
			}
			out = append(out, leaves(f.Type, strings.TrimPrefix(at+"."+name, "."))...)
		}
		return out
	}
	return []string{at}
}
