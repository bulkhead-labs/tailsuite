package tailscale

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	// unmarked is it without the SSH markers, and bare without any ssh rule.
	unmarked, bare []byte
	// rules are its own ssh rules.
	rules string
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
		c := namedCopy{name: name}
		c.policy, err = withMarkers(low.Policy, copyPort, sshlogins.Plan().Devices)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c.unmarked, err = withMarkers(low.Policy, copyPort, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c.bare = c.unmarked
		if rules := sshRules(t, low.Policy); rules != nil {
			if c.bare, err = engine.ApplyPatch(c.unmarked, []engine.PatchOp{{Op: "remove", Path: "/ssh"}}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			c.rules = string(bytes.Join(rules, []byte(", ")))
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
// known answers bear out. So a kind is only as sure as the names that were tried.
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
	for name, list := range map[string][]string{"src": r.Src, "dst": r.Dst, "users": r.Users} {
		switch {
		case len(list) == 0:
			parts = append(parts, "an empty "+name)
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

// unseen are the parts that a copy can hold and that nobody has seen Tailscale's API
// save. If it refuses one, a run under such a policy ends with nothing proven.
// TestSSHForms asks about each.
//
// The first is in every copy for a lab with an SSH server. A marker's rule is from a tag
// to itself, and so is a user's to their own device once users are tags. Tailscale's
// docs allow a rule "From a tagged device to another tagged device, for any tags" (its
// Tailscale SSH page, checked 2026-12-30).
//
// But for one, the others are there only when the user's own rule has them. A group and
// a user in it become the same tag twice.
var unseen = []string{
	"tag to the same tag",
	"a name twice in src",
	"a name twice in dst",
	"a name twice in users",
	"a space after the action",
	"a null checkPeriod in a rule to accept",
	"an empty acceptEnv",
	"acceptEnv with a * alone",
	"acceptEnv with a ? alone",
	"acceptEnv with a ? before a name",
	"acceptEnv with a ? between names",
	"acceptEnv with a ? among wildcards in a row",
	"acceptEnv with a small letter",
	"acceptEnv with a digit",
	"an account with white space after it",
	"an account with a capital",
	"an account with a control character",
	"an account longer than 32",
	"an account that's a number",
	"an account that starts with a digit",
	"an account that starts with a dash",
	"an account that's a role",
	"an account that's an autogroup nobody knows",
	"an account with another prefix",
	`an account "autogroup:shared"`,
	`an account "autogroup:danger-all"`,
}

// knownParts are those of the rules that Tailscale's API is known to save, and unseen
// with every punctuation mark that an account can have in it.
func knownParts(t *testing.T) (saved, asked map[string]bool) {
	t.Helper()
	saved, asked = map[string]bool{}, map[string]bool{}
	for _, f := range sshforms.Forms() {
		if f.Saved {
			for _, part := range sshParts(t, sshRules(t, sshforms.Policy(f.Rule))[0]) {
				saved[part] = true
			}
		}
	}
	for _, part := range unseen {
		asked[part] = true
	}
	for _, c := range " !\"#$%&'()*+,./;<=>?[\\]^_`{|}~" {
		asked[fmt.Sprintf("an account with a %q in it", c)] = true
	}
	return saved, asked
}

// Each ssh rule in these copies, a marker's too, is made of parts that Tailscale's API
// is known to save (0065), or that TestSSHForms asks it about. A part that it refuses
// would cost a run its policy.
//
// The copies are of the forms' policies and of those that the logins and the suite are
// tried under. TestACopysNames has other names, and nothing tries every rule that a user
// can write.
func TestTailscaleSSHCopy(t *testing.T) {
	saved, asked := knownParts(t)
	for part := range asked {
		if saved[part] {
			t.Errorf("the API is known to save %s: it's no exception any more", part)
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
				if !saved[part] && !asked[part] {
					t.Errorf("%s: %s has %s, which the API isn't known to save and isn't asked about", c.name, r, part)
				}
			}
		}
	}
	for part := range asked {
		if !held[part] {
			t.Errorf("no copy has %s, so TestSSHForms doesn't ask about it", part)
		}
	}
}

// Whatever a rule's users and acceptEnv name, a copy that holds the rule has no part
// but those that TestTailscaleSSHCopy accounts for.
func TestACopysNames(t *testing.T) {
	saved, asked := knownParts(t)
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
				if !saved[part] && !asked[part] {
					t.Errorf("%s: %q has %s, which the API isn't known to save and isn't asked about", field, name, part)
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

// unaskedForms are policies that each have one ssh rule that no copy holds and that
// Tailscale's API isn't known to have been asked about, by the rule. The rest of each
// is the engine's copy, which has alice and bob as tags.
func unaskedForms(t *testing.T) map[string][]byte {
	t.Helper()
	low, err := sshCopy(string(sshforms.Policy()))
	if err != nil {
		t.Fatal(err)
	}
	users := strings.NewReplacer("alice@example.com", TagForUser("alice@example.com"), "bob@example.com", TagForUser("bob@example.com"))
	out := map[string][]byte{}
	for _, f := range sshforms.Forms() {
		if f.Saved || !f.Refused() && f.Tailscale == "" {
			continue
		}
		rule := users.Replace(f.Rule)
		pol, err := engine.ApplyPatch(low.Policy, []engine.PatchOp{
			{Op: "add", Path: "/ssh", Value: json.RawMessage("[" + rule + "]")},
			{Op: "add", Path: "/tagOwners/" + TagForUser("bob@example.com"), Value: json.RawMessage("[]")},
		})
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		out[f.Name+" "+rule] = pol
	}
	return out
}

func TestUnaskedForms(t *testing.T) {
	forms := unaskedForms(t)
	if len(forms) == 0 {
		t.Fatal("no forms")
	}
	for name, pol := range forms {
		f, err := policy.Parse(pol)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, has := f.Policy.TagOwners[TagForUser("alice@example.com")]; !has || len(f.Policy.SSH) != 1 || f.Policy.Tests != nil {
			t.Errorf("%s: %s", name, pol)
		}
	}
}
