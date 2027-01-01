package tailscale

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/tailscale/hujson"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// sshCopy is the engine's copy of a policy for a lab that runs sshlogins.Plan.
func sshCopy(src string) (engine.Lowering, error) {
	f, err := policy.Parse([]byte(src))
	if err != nil {
		return engine.Lowering{}, err
	}
	m := model.Tailnet{Policy: f, Users: sshforms.Users()}
	for _, d := range sshlogins.Plan().Devices {
		m.Devices = append(m.Devices, model.Device{Name: d.Name, User: d.User, Tags: d.Tags, SSH: d.SSH})
	}
	low, err := Lower(m)
	return low, errors.Join(err, low.Err())
}

// copyPort is the port of the copies' markers here.
const copyPort = 41000

// namedCopy is the engine's copy of a policy, with its markers.
type namedCopy struct {
	name   string
	policy []byte
	// rules are its own ssh rules, without the markers'.
	rules [][]byte
}

// sshCopies are its copies of policies that each have one ssh rule it keeps, and of
// those that the logins are tried under.
func sshCopies(t *testing.T) []namedCopy {
	t.Helper()
	var out []namedCopy
	add := func(name, src string) {
		low, err := sshCopy(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c := namedCopy{name: name, rules: sshRules(t, low.Policy)}
		c.policy, err = withMarkers(low.Policy, copyPort, sshlogins.Plan().Devices, 0, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, c)
	}
	for _, f := range sshforms.Forms() {
		if !f.Refused() && f.Tailscale == "" {
			add(f.Name, string(sshforms.Policy(f.Rule)))
		}
	}
	for i, p := range sshlogins.Policies() {
		add(fmt.Sprintf("the logins' policy %d", i+1), p)
	}
	add("the suite's policy", string(loginsProject(t).Tailnet.Policy.Raw))
	return out
}

// savedRules are the ssh rules in the engine's copies that Tailscale's API has saved
// for tailsuite, as testdata/ssh_saved.hujson has them.
func savedRules(t *testing.T) map[string]bool {
	t.Helper()
	pol, err := os.ReadFile("testdata/ssh_saved.hujson")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range sshRules(t, pol) {
		out[string(r)] = true
	}
	return out
}

// sshRules are a policy's ssh rules as they're written, or nil when it has no such
// section.
func sshRules(t *testing.T, pol []byte) [][]byte {
	t.Helper()
	pol, err := hujson.Standardize(slices.Clone(pol))
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ SSH []json.RawMessage }
	if err := json.Unmarshal(pol, &p); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, r := range p.SSH {
		var b bytes.Buffer
		if err := json.Compact(&b, r); err != nil {
			t.Fatal(err)
		}
		out = append(out, b.Bytes())
	}
	return out
}

// sshParts are the kinds of thing an ssh rule says. Tailscale's API is taken to judge a
// rule by them, and not by which tag or account it names: that's a guess, which its
// answers bear out. So a kind is only as sure as the names that were tried.
func sshParts(t *testing.T, rule []byte) []string {
	t.Helper()
	var r policy.SSHRule
	var fields map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(rule, &r), json.Unmarshal(rule, &fields)); err != nil {
		t.Fatalf("%s: %v", rule, err)
	}
	action := strings.Trim(r.Action, " ")
	parts := []string{"the action " + strconv.Quote(action)}
	if strings.HasPrefix(r.Action, " ") {
		parts = append(parts, "a space before the action")
	}
	if strings.HasSuffix(r.Action, " ") {
		parts = append(parts, "a space after the action")
	}
	for name, value := range fields {
		switch {
		case string(value) == "null":
			parts = append(parts, "a null "+name+" in a rule to "+action)
		case name == "acceptEnv" && len(r.AcceptEnv) == 0:
			parts = append(parts, "an empty acceptEnv")
		case !slices.Contains([]string{"action", "src", "dst", "users", "acceptEnv"}, name):
			parts = append(parts, "a "+name+" in a rule to "+action)
		}
	}
	for name, list := range map[string][]string{"src": r.Src, "dst": r.Dst, "users": r.Users, "acceptEnv": r.AcceptEnv} {
		switch {
		case len(list) == 0:
			if name != "acceptEnv" { // a rule needs none, and the loop above has one that's empty
				parts = append(parts, "an empty "+name)
			}
		case len(slices.Compact(slices.Sorted(slices.Values(list)))) < len(list):
			parts = append(parts, "a name twice in "+name)
		case len(list) > 1:
			parts = append(parts, "several names in "+name)
		}
	}
	kind := func(v string) string { return string(policy.KindOf(v, nil)) }
	for _, src := range r.Src {
		for _, dst := range r.Dst {
			to := "another"
			if src == dst {
				to = "the same"
			}
			parts = append(parts, fmt.Sprintf("%s to %s %s", kind(src), to, kind(dst)))
		}
	}
	for _, u := range r.Users {
		parts = append(parts, accountParts(u)...)
	}
	for _, env := range r.AcceptEnv {
		parts = append(parts, envParts(env)...)
	}
	slices.Sort(parts)
	return slices.Compact(parts)
}

func accountParts(account string) (parts []string) {
	add := func(what string) { parts = append(parts, "an account "+what) }
	name := strings.TrimSpace(account)
	if before, after, _ := strings.Cut(account, name); before != "" {
		add("with white space before it")
	} else if after != "" {
		add("with white space after it")
	}
	prefix, rest, colon := strings.Cut(name, ":")
	switch {
	case name == "root" || prefix == "autogroup" && slices.Contains([]string{"danger-all", "internet", "member", "nonroot", "self", "shared", "tagged"}, rest):
		add(strconv.Quote(name))
		return parts
	case roleAutogroups[name] != "":
		add("that's a role")
		return parts
	case prefix == "autogroup" && colon:
		add("that's an autogroup nobody knows")
		return parts
	case colon && (prefix == "group" || prefix == "tag"):
		add("that's a " + prefix)
		return parts
	case prefix == "localpart" && colon:
		add("that's a localpart")
		return parts
	case colon:
		add("with another prefix")
		return parts
	case strings.Trim(name, "0123456789") == "":
		add("that's a number")
	case name[0] >= '0' && name[0] <= '9':
		add("that starts with a digit")
	case name[0] == '-':
		add("that starts with a dash")
	}
	if len(name) > 32 {
		add("longer than 32")
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-':
			add("by its name")
		case c >= 'A' && c <= 'Z':
			add("with a capital")
		case unicode.IsControl(c):
			add("with a control character")
		case c > unicode.MaxASCII:
			add("that isn't in ASCII")
		default:
			add(fmt.Sprintf("with a %q in it", c))
		}
	}
	return parts
}

func envParts(pattern string) (parts []string) {
	add := func(what string) { parts = append(parts, "acceptEnv with "+what) }
	wildcard := func(c rune) bool { return c == '*' || c == '?' }
	for _, c := range pattern {
		switch {
		case wildcard(c):
		case c >= 'A' && c <= 'Z' || c == '_':
			add("a capital or _")
		case c >= 'a' && c <= 'z':
			add("a small letter")
		case c >= '0' && c <= '9':
			add("a digit")
		default:
			add(strconv.QuoteRune(c))
		}
	}
	for at := 0; at < len(pattern); {
		end := at
		for end < len(pattern) && wildcard(rune(pattern[end])) {
			end++
		}
		switch run := pattern[at:end]; {
		case run == "":
			end++
		case len(run) > 1:
			add("wildcards in a row")
			if strings.Contains(run, "?") {
				add("a ? among wildcards in a row")
			}
		default:
			where := map[[2]bool]string{{true, true}: "alone", {true, false}: "before a name", {false, true}: "after a name", {false, false}: "between names"}
			add("a " + run + " " + where[[2]bool{at == 0, end == len(pattern)}])
		}
		at = end
	}
	return parts
}

// unseen are the parts that a copy can hold and that tailsuite hasn't seen Tailscale's
// API save, each with what's known of it. If the API refuses one, a run under such a
// policy ends with nothing proven. TestSSHForms asks about each until it's answered.
var unseen = map[string]string{
	"a space before the action": "headscale's recordings have it saved, and the run of 2026-12-31 got no answer",
}

// savedParts are those of the rules that the API has saved for tailsuite.
func savedParts(t *testing.T) map[string]bool {
	t.Helper()
	saved := map[string]bool{}
	for r := range savedRules(t) {
		for _, part := range sshParts(t, []byte(r)) {
			saved[part] = true
		}
	}
	return saved
}

// Each ssh rule in these copies, a marker's too, is made of parts that Tailscale's API
// has saved for tailsuite, or that TestSSHForms asks it about. A part that it refuses
// would cost a run its policy, as a rule with no source did (0065).
//
// The copies are of the forms' policies and of those that the logins and the suite are
// tried under. TestACopysNames has other names, and nothing tries every rule that a user
// can write.
func TestTailscaleSSHCopy(t *testing.T) {
	saved := savedParts(t)
	for part := range unseen {
		if saved[part] {
			t.Errorf("the API has saved %s: it's no exception any more", part)
		}
	}
	held := map[string]bool{}
	for _, c := range sshCopies(t) {
		rules := sshRules(t, c.policy)
		if len(rules) == 0 {
			t.Errorf("%s: no ssh rule, not even a marker's", c.name)
		}
		for _, r := range rules {
			for _, part := range sshParts(t, r) {
				held[part] = true
				if !saved[part] && unseen[part] == "" {
					t.Errorf("%s: %s has %s, which nobody here has seen the API save: leave such a rule out, or list the part in unseen with what's known of it", c.name, r, part)
				}
			}
		}
	}
	for part := range unseen {
		if !held[part] {
			t.Errorf("no copy has %s, so TestSSHForms doesn't ask about it", part)
		}
	}
}

// What the run of 2026-12-31 answered is in sshforms and in testdata/ssh_saved.hujson,
// and they agree: a form counts as saved by it only if its copy's rule is there, and no
// rule that it refused is.
func TestTheRecordHasTheForms(t *testing.T) {
	saved := savedRules(t)
	for _, f := range sshforms.Forms() {
		if !f.Asked {
			continue
		}
		if f.Refused() {
			if !f.Rejected || saved[string(sshRules(t, asTags(f.Rule))[0])] {
				t.Errorf("%s: the run saved it, or didn't refuse it: %+v", f.Name, f)
			}
			continue
		}
		low, err := sshCopy(string(sshforms.Policy(f.Rule)))
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		for _, r := range sshRules(t, low.Policy) {
			if !f.Saved || !saved[string(r)] {
				t.Errorf("%s: its copy has %s, which the API didn't save on 2026-12-31, so the form isn't Asked any more: %+v", f.Name, r, f)
			}
		}
	}
}

// asTags is a policy with one rule, as the engine's copy would have it if it kept every
// rule.
func asTags(rule string) []byte {
	return []byte(`{"ssh": [` + asTag(rule, "alice@example.com") + `]}`)
}

// Whatever a rule's users and acceptEnv name, a copy that holds the rule has no part
// but those that TestTailscaleSSHCopy accounts for.
func TestACopysNames(t *testing.T) {
	saved := savedParts(t)
	try := func(field, name string) (kept bool) {
		quoted, err := json.Marshal([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]string{"users": `["root"]`}
		fields[field] = string(quoted)
		rule := `{"action": "accept", "src": ["tag:prod"], "dst": ["tag:db"]`
		for _, f := range slices.Sorted(maps.Keys(fields)) {
			rule += `, "` + f + `": ` + fields[f]
		}
		low, err := sshCopy(string(sshforms.Policy(rule + "}")))
		if err != nil {
			return false // it refuses the run
		}
		rules := sshRules(t, low.Policy)
		for _, r := range rules {
			for _, part := range sshParts(t, r) {
				if !saved[part] && unseen[part] == "" {
					t.Errorf("%s: %q has %s, which nobody here has seen the API save", field, name, part)
				}
			}
		}
		return len(rules) > 0
	}
	kept := map[string]int{}
	count := func(field, name string) {
		if try(field, name) {
			kept[field]++
		}
	}
	for c := rune(1); c < 0x180; c++ {
		for _, name := range []string{string(c), string(c) + "a", "a" + string(c) + "a", "a" + string(c)} {
			count("users", name)
		}
	}
	for name := range roleAutogroups {
		count("users", name)
	}
	for _, prefix := range []string{"autogroup", "group", "tag", "user", "ipset", "posture", "host", "svc", "a"} {
		for _, name := range []string{"", "a", "member", "nonroot", "shared", "*"} {
			count("users", prefix+":"+name)
		}
	}
	patterns := []string{""}
	for range 4 {
		for _, p := range patterns {
			for _, c := range "Aa1_*?" {
				patterns = append(patterns, p+string(c))
			}
		}
	}
	slices.Sort(patterns)
	for _, p := range slices.Compact(patterns) {
		if len(p) <= 4 {
			count("acceptEnv", p)
		}
	}
	// The control: most names are kept.
	if kept["users"] < 1000 || kept["acceptEnv"] < 1000 {
		t.Errorf("the copies kept only %v names", kept)
	}
}

func TestSSHParts(t *testing.T) {
	const plain = `{"action": "accept", "src": ["tag:a"], "dst": ["tag:b"], "users": ["root"]}`
	for name, c := range map[string]struct{ was, is, adds string }{
		"itself":               {`["tag:b"]`, `["tag:a"]`, "tag to the same tag"},
		"no source":            {`"src": ["tag:a"], `, ``, "an empty src"},
		"two":                  {`["tag:b"]`, `["tag:b", "tag:c"]`, "several names in dst"},
		"one twice":            {`["tag:a"]`, `["tag:a", "tag:c", "tag:a"]`, "a name twice in src"},
		"an address":           {`["tag:a"]`, `["192.0.2.1"]`, "address to another tag"},
		"a marker's account":   {`"root"`, `"tailsuite-marker-41000"`, "an account by its name"},
		"a tab":                {`"root"`, `"\troot"`, "an account with white space before it"},
		"a space after it":     {`"root"`, `"root "`, "an account with white space after it"},
		"a mark":               {`"root"`, `"db_admin"`, `an account with a '_' in it`},
		"a role":               {`"root"`, `"autogroup:admin"`, "an account that's a role"},
		"a checkPeriod":        {`"src"`, `"checkPeriod": "1h", "src"`, "a checkPeriod in a rule to accept"},
		"a null checkPeriod":   {`"src"`, `"checkPeriod": null, "src"`, "a null checkPeriod in a rule to accept"},
		"a variable twice":     {`"src"`, `"acceptEnv": ["A", "A"], "src"`, "a name twice in acceptEnv"},
		"no variables":         {`"src"`, `"acceptEnv": [], "src"`, "an empty acceptEnv"},
		"a * after a name":     {`"src"`, `"acceptEnv": ["GIT_*"], "src"`, "acceptEnv with a * after a name"},
		"a * alone":            {`"src"`, `"acceptEnv": ["*"], "src"`, "acceptEnv with a * alone"},
		"wildcards":            {`"src"`, `"acceptEnv": ["A*?B"], "src"`, "acceptEnv with a ? among wildcards in a row"},
		"an action with space": {`"accept"`, `"accept "`, "a space after the action"},
		"another action":       {`"accept"`, `"check"`, `the action "check"`},
	} {
		rule := strings.Replace(plain, c.was, c.is, 1)
		if parts := sshParts(t, []byte(rule)); !slices.Contains(parts, c.adds) || slices.Contains(sshParts(t, []byte(plain)), c.adds) {
			t.Errorf("%s: %q, want %q only there", name, parts, c.adds)
		}
	}
}
