// Package sshforms is the ssh rules that tests ask about: every kind of rule
// that Tailscale's API is known to save or to reject, and some that nobody has
// asked it about. Only tests use it.
//
// The answers are its API's own, from two places:
//
//   - tailsuite asked it on 2026-12-31, in a tailnet with no users
//     (https://github.com/bulkhead-labs/tailsuite/actions/runs/52787178037). Those
//     forms have Asked.
//   - headscale's authors asked it in April and May 2026, and headscale 0.29.6 keeps
//     the answers in hscontrol/policy/v2/testdata/ssh_results. Four of them are about
//     a policy's groups or tagOwners, not its ssh rule, so they aren't here.
//
// Where the two differ, the later one is here. Decision 0065 has what the answers are
// used for, and those of October and November 2026 that nothing here uses yet.
package sshforms

import (
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
)

// Default is the ssh rule Tailscale gives a new tailnet (its Tailscale SSH
// page, checked 2026-12-30).
const Default = `{"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot", "root"]}`

// Form is one ssh rule.
type Form struct {
	// Name says what's in it.
	Name string
	Rule string
	// At and Why are for a form that refuses the run on both engines: its place
	// under the rule, such as "/action" ("/" is the rule itself), and part of
	// what the refusal says.
	At, Why string
	// Headscale and Tailscale are the capability for which that engine's copy
	// leaves the rule out, or "" when the copy holds it.
	Headscale, Tailscale engine.Capability
	// Saved and Rejected say what Tailscale's API is known to do with it. With
	// neither, nobody is known to have asked it.
	Saved, Rejected bool
	// Asked says that the answer is the one tailsuite got on 2026-12-31. It asked
	// about the Tailscale engine's copy of the rule, in which users are tags. Without
	// it, the answer rests on headscale's recordings alone.
	Asked bool
}

// Refused says whether the form refuses the run.
func (f Form) Refused() bool { return f.At != "" }

// Users are the tailnet's users. Whether autogroup:admin has the owner in it,
// Tailscale's docs don't say.
func Users() []model.User {
	return []model.User{
		{Login: "alice@example.com", Roles: []string{"owner"}},
		{Login: "bob@example.com", Roles: []string{"member"}},
	}
}

// Policy is a policy with some ssh rules, in which alice reaches tag:prod on 22
// and 80. It defines what most forms name. TestSSHForms defines the rest where it
// asks Tailscale's API about them (internal/engine/tailscale).
func Policy(rules ...string) []byte {
	ssh := ""
	if len(rules) > 0 {
		ssh = `,
	"ssh": [` + strings.Join(rules, ", ") + `]`
	}
	return []byte(`{
	"groups": {"group:eng": ["alice@example.com"]},
	"tagOwners": {"tag:prod": [], "tag:db": []},
	"hosts": {"web": "192.0.2.10", "marker": "192.0.2.77"},
	"ipsets": {"ipset:office": ["add 192.0.2.0/24"]},
	"grants": [
		{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22", "tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
	],
	"tests": [
		{"src": "alice@example.com", "proto": "tcp", "accept": ["tag:prod:80"], "deny": ["tag:db:5432"]},
	]` + ssh + `,
}`)
}

// rule is an ssh rule from alice to tag:prod as root, with other fields in
// place of those: "" leaves one out.
func rule(fields ...string) string {
	order := []string{"action", "src", "dst", "users"}
	values := map[string]string{"action": `"accept"`, "src": `["alice@example.com"]`, "dst": `["tag:prod"]`, "users": `["root"]`}
	for field := range slices.Chunk(fields, 2) {
		name, value := field[0], field[1]
		if _, ok := values[name]; !ok {
			order = append(order, name)
		}
		values[name] = value
	}
	var out []string
	for _, name := range order {
		if values[name] != "" {
			out = append(out, `"`+name+`": `+values[name])
		}
	}
	return "{" + strings.Join(out, ", ") + "}"
}

// Forms are the rules.
func Forms() []Form {
	const (
		sshCheck, member, tagged   = engine.SSHCheck, engine.AutogroupMember, engine.AutogroupTagged
		localpart, unclear, shared = engine.SSHLocalpart, engine.UnclearName, engine.AutogroupShared
	)
	saved := func(name, rule string, headscale engine.Capability) Form {
		return Form{Name: name, Rule: rule, Headscale: headscale, Saved: true, Asked: true}
	}
	recorded := func(name, rule string, headscale, tailscale engine.Capability) Form {
		return Form{Name: name, Rule: rule, Headscale: headscale, Tailscale: tailscale, Saved: true}
	}
	unknown := func(name, rule string, headscale, tailscale engine.Capability) Form {
		return Form{Name: name, Rule: rule, Headscale: headscale, Tailscale: tailscale}
	}
	rejected := func(name, rule string, headscale, tailscale engine.Capability) Form {
		return Form{Name: name, Rule: rule, Headscale: headscale, Tailscale: tailscale, Rejected: true}
	}
	refused := func(name, rule, at, why string) Form {
		return Form{Name: name, Rule: rule, At: at, Why: why}
	}
	refusedByAPI := func(name, rule, at, why string) Form {
		return Form{Name: name, Rule: rule, At: at, Why: why, Rejected: true}
	}
	refusedInRun := func(name, rule, at, why string) Form {
		return Form{Name: name, Rule: rule, At: at, Why: why, Rejected: true, Asked: true}
	}
	return []Form{
		// What Tailscale saves. Those that are only recorded are left out of the engine's
		// copy, but for the action with a space: the run got no answer about that one.
		recorded("Tailscale's default rule", Default, "", sshCheck),
		saved("a user to a tag", rule(), ""),
		saved("a user to their own device", rule("dst", `["alice@example.com"]`), ""),
		saved("a group", rule("src", `["group:eng"]`), ""),
		saved("two users", rule("src", `["alice@example.com", "bob@example.com"]`), ""),
		saved("a tag to a tag", rule("src", `["tag:prod"]`, "dst", `["tag:db"]`), ""),
		saved("two tags", rule("dst", `["tag:prod", "tag:db"]`), ""),
		saved("an account by its name", rule("users", `["ubuntu"]`), ""),
		saved("any account but root", rule("users", `["autogroup:nonroot"]`), ""),
		saved("an account with a space", rule("users", `[" root"]`), ""),
		saved("an account with a tab", rule("users", `["\troot"]`), ""),
		saved("an account that isn't in ASCII", rule("users", `["🚀"]`), ""),
		saved("autogroups as accounts", rule("users", `["autogroup:member", "autogroup:self", "autogroup:tagged", "autogroup:internet"]`), ""),
		saved("a group as an account", rule("users", `["group:foo"]`), ""),
		saved("a tag as an account", rule("users", `["tag:foo"]`), ""),
		recorded("an action with a space", rule("action", `" accept"`), "", ""),
		saved("acceptEnv", rule("acceptEnv", `["GIT_*", "CUSTOM_VAR_?", "**"]`), ""),
		saved("a variable's name in acceptEnv", rule("acceptEnv", `["TERM"]`), ""),
		saved("a * anywhere in acceptEnv", rule("acceptEnv", `["*X", "X*", "X*Y", "*X*"]`), ""),
		saved("a null acceptEnv", rule("acceptEnv", `null`), ""),
		recorded("a check", rule("action", `"check"`), "", sshCheck),
		recorded("a check with a period", rule("action", `"check"`, "checkPeriod", `"1h"`), "", sshCheck),
		recorded("a check every time", rule("action", `"check"`, "checkPeriod", `"always"`), "", sshCheck),
		recorded("the longest checkPeriod", rule("action", `"check"`, "checkPeriod", `"168h"`), "", sshCheck),
		recorded("a checkPeriod under the docs' shortest", rule("action", `"check"`, "checkPeriod", `"30s"`), "", sshCheck),
		recorded("a checkPeriod of nothing", rule("action", `"check"`, "checkPeriod", `"0s"`), "", sshCheck),
		recorded("a null checkPeriod", rule("action", `"check"`, "checkPeriod", `null`), "", sshCheck),
		recorded("a login tied to the source's", rule("users", `["localpart:*@example.com"]`), "", localpart),
		recorded("a localpart with no address", rule("users", `["localpart:foo"]`), "", localpart),
		recorded("a localpart of one user", rule("users", `["localpart:foo@example.com"]`), "", localpart),
		recorded("a localpart with no domain", rule("users", `["localpart:*@"]`), "", localpart),
		recorded("an empty localpart", rule("users", `["localpart:"]`), "", localpart),
		recorded("every member", rule("src", `["autogroup:member"]`), "", member),
		recorded("every tagged device", rule("src", `["autogroup:tagged"]`), "", tagged),
		saved("a user with a space", rule("src", `[" alice@example.com"]`), unclear),
		saved("a domain's users", rule("src", `["user:*@example.com"]`), unclear),
		recorded("a tag with a space", rule("dst", `["tag:prod "]`), unclear, unclear),
		saved("a tag to itself", rule("src", `["tag:prod"]`, "dst", `["tag:prod"]`), ""),
		saved("a group, and a user in it", rule("src", `["group:eng", "alice@example.com"]`), ""), // one tag twice, once users are tags
		saved("a tag twice, and an account", rule("dst", `["tag:prod", "tag:prod"]`, "users", `["root", "root"]`), ""),
		saved("an account in capitals", rule("users", `["Root"]`), ""),
		saved("an account with an underscore", rule("users", `["db_admin"]`), ""),
		saved("an account that's a number", rule("users", `["123"]`), ""),
		saved("an account that starts with a digit", rule("users", `["1password"]`), ""),
		saved("an account that starts with a dash", rule("users", `["-root"]`), ""),
		saved("an account with a dot", rule("users", `["first.last"]`), ""),
		saved("an account with a $", rule("users", `["web$"]`), ""),
		saved("an account with a backslash", rule("users", `["EXAMPLE\\alice"]`), ""),
		saved("an account with a * in it", rule("users", `["db-*"]`), ""),
		saved("an account with a space in it", rule("users", `["web admin"]`), ""),
		saved("an account with a space after it", rule("users", `["root "]`), ""),
		saved("an account with a control character", rule("users", `["a\u0007b"]`), ""),
		saved("accounts with all other punctuation", rule("users", `["a!", "a\"", "a#", "a%", "a&", "a'", "a(", "a)", "a+", "a,", "a/", "a;", "a<", "a=", "a>", "a?", "a[", "a]", "a^", "a{", "a|", "a}", "a~", "a`+"`"+`"]`), ""),
		saved("an account longer than Linux takes", rule("users", `["a23456789-123456789-123456789-123"]`), ""),
		saved("a role as an account", rule("users", `["autogroup:admin"]`), ""),
		saved("the other autogroups as accounts", rule("users", `["autogroup:shared", "autogroup:danger-all"]`), ""),
		saved("an autogroup that isn't one, as an account", rule("users", `["autogroup:nobody"]`), ""),
		saved("a Service as an account", rule("users", `["svc:x"]`), ""),
		saved("a * alone in acceptEnv", rule("acceptEnv", `["*"]`), ""),
		saved("a ? anywhere in acceptEnv", rule("acceptEnv", `["?X", "X?Y", "?", "*?"]`), ""),
		saved("small letters in acceptEnv", rule("acceptEnv", `["lang"]`), ""),
		saved("digits in acceptEnv", rule("acceptEnv", `["X11", "1"]`), ""),
		saved("a variable twice in acceptEnv", rule("acceptEnv", `["TERM", "TERM"]`), ""),
		saved("an empty acceptEnv", rule("acceptEnv", `[]`), ""),
		saved("a null checkPeriod without a check", rule("checkPeriod", `null`), ""),
		saved("an action with a space after it", rule("action", `"accept "`), ""),
		saved("an action with an escape", rule("action", `"\u0061ccept"`), engine.SSH),
		saved("a user in another case", rule("dst", `["Alice@example.com"]`), unclear),

		// What nobody is known to have asked its API about. An engine's copy holds
		// those that have no capability for it here.
		unknown("a recorder", rule("recorder", `["tag:db"]`, "enforceRecorder", `true`), "", ""),
		unknown("a posture", rule("srcPosture", `["posture:mac"]`), "", ""),
		unknown("a posture and every member", rule("src", `["autogroup:member"]`, "srcPosture", `["posture:mac"]`), "", member),
		unknown("an action with a tab", rule("action", `"\taccept"`), engine.SSH, engine.SSH),
		unknown("a checkPeriod with an escape", rule("action", `"check"`, "checkPeriod", `"\u0031h"`), engine.SSH, sshCheck),
		unknown("an empty checkPeriod", rule("action", `"check"`, "checkPeriod", `""`), engine.SSH, sshCheck),
		unknown("a checkPeriod with a space", rule("action", `"check"`, "checkPeriod", `" 1h"`), engine.SSH, sshCheck),
		unknown("a checkPeriod in another case", rule("action", `"check"`, "checkPeriod", `"Always"`), engine.SSH, sshCheck),
		unknown("a checkPeriod without a check", rule("checkPeriod", `"1h"`), engine.SSH, engine.SSH),
		unknown("acceptEnv with a space", rule("acceptEnv", `[" "]`), "", engine.SSH),
		unknown("everybody", rule("src", `["*"]`), engine.SSH, engine.SSH),
		unknown("everybody, outsiders too", rule("src", `["autogroup:danger-all"]`), engine.SSH, engine.SSH),
		unknown("an address", rule("src", `["192.0.2.1"]`), engine.SSH, engine.SSH),
		unknown("a tailnet address", rule("src", `["100.64.0.9"]`), engine.SSH, engine.SSH),
		unknown("the readiness marker's address", rule("src", `["192.0.2.77"]`), engine.SSH, engine.SSH),
		unknown("a prefix", rule("src", `["192.0.2.0/24"]`), engine.SSH, engine.SSH),
		unknown("a host", rule("src", `["web"]`), engine.SSH, engine.SSH),
		unknown("a host at the marker's address", rule("src", `["marker"]`), engine.SSH, engine.SSH),
		unknown("an IP set", rule("src", `["ipset:office"]`), engine.IPSets, engine.IPSets),
		unknown("outside users", rule("src", `["autogroup:shared"]`), shared, shared),
		unknown("a role", rule("src", `["autogroup:owner"]`), "", engine.RoleAutogroups),
		unknown("a role nobody holds", rule("src", `["autogroup:auditor"]`), "", engine.RoleAutogroups),
		unknown("a role the lab can't tell", rule("src", `["autogroup:admin"]`), unclear, engine.RoleAutogroups),
		unknown("the internet", rule("src", `["autogroup:internet"]`), unclear, unclear),
		unknown("autogroup:self as a source", rule("src", `["autogroup:self"]`), unclear, member),
		unknown("an autogroup that isn't one", rule("src", `["autogroup:nobody"]`), unclear, unclear),
		unknown("a bare name", rule("src", `["alice"]`), unclear, unclear),
		unknown("a name with a prefix nobody knows", rule("src", `["svc:web"]`), unclear, unclear),
		unknown("an empty name", rule("src", `[""]`), unclear, unclear),
		unknown("a null name", rule("src", `[null]`), unclear, unclear),
		unknown("a group nothing defines", rule("src", `["group:undefined"]`), unclear, unclear),
		unknown("a group in an identity provider", rule("src", `["group:security@example.com"]`), unclear, unclear),
		unknown("a group with a space", rule("src", `["group:eng "]`), unclear, unclear),
		unknown("a tag nothing defines", rule("dst", `["tag:undefined"]`), unclear, unclear),
		unknown("a tag no policy could define", rule("dst", `["tag:1 a"]`), unclear, unclear),
		unknown("a tag that's a number", rule("dst", `["tag:22"]`), unclear, unclear),
		unknown("every user's device", rule("dst", `["autogroup:member"]`), member, member),
		unknown("every tagged device as a destination", rule("dst", `["autogroup:tagged"]`), "", tagged),
		unknown("a tag to a user's own devices", rule("src", `["tag:prod"]`, "dst", `["autogroup:self"]`), member, member),
		unknown("a tag to every user's", rule("src", `["autogroup:tagged"]`, "dst", `["autogroup:member"]`), member, tagged),
		unknown("the internet as a destination", rule("dst", `["autogroup:internet"]`), unclear, unclear),
		unknown("a role as a destination", rule("dst", `["autogroup:owner"]`), engine.RoleAutogroups, engine.RoleAutogroups),

		unknown("a group as a destination", rule("dst", `["group:eng"]`), engine.SSH, engine.SSH),
		unknown("a group whose name is a number, as a destination", rule("dst", `["group:22"]`), engine.SSH, engine.SSH),

		// What its API rejects and tailsuite can't tell: which domains are the
		// tailnet's. In capitals, its own isn't.
		rejected("a login tied to another domain's", rule("users", `["localpart:*@example.org"]`), "", localpart),
		rejected("a login tied to a domain in capitals", rule("users", `["localpart:*@EXAMPLE.COM"]`), "", localpart),
		rejected("another domain's users", rule("src", `["user:*@example.org"]`), unclear, ""),

		// What its API rejects. The recordings have the first four saved.
		refusedInRun("no src", rule("src", ""), "/", "has no src"),
		refusedInRun("an empty src", rule("src", `[]`), "/src", "has an empty src list"),
		refusedInRun("no dst", rule("dst", ""), "/", "has no dst"),
		refusedInRun("an empty dst", rule("dst", `[]`), "/dst", "has an empty dst list"),
		refusedInRun("a user, and nobody as a source", rule("src", `[]`, "dst", `["alice@example.com"]`), "/src", "has an empty src list"),
		refusedInRun("a check from a tag", rule("action", `"check"`, "src", `["tag:prod"]`, "dst", `["tag:db"]`), "/src/0", `src has "tag:prod", and Tailscale takes no tag as the source of a check`),
		refusedByAPI("no action", rule("action", ""), "/", "has no action"),
		refusedByAPI("an empty action", rule("action", `""`), "/action", `action is ""`),
		refusedByAPI("a deny", rule("action", `"deny"`), "/action", `action is "deny"`),
		refusedByAPI("an action in another case", rule("action", `"Accept"`), "/action", `action is "Accept"`),
		refusedByAPI("no users", rule("users", ""), "/", "has no users"),
		refusedByAPI("empty users", rule("users", `[]`), "/users", "has an empty users list"),
		refusedByAPI("null users", rule("users", `null`), "/users", "has null for its users"),
		refusedByAPI("an empty account", rule("users", `["root", ""]`), "/users/1", `users has "", and Tailscale takes no empty name there: write`),
		refusedByAPI("every account", rule("users", `["root", "*"]`), "/users/1", `users has "*", and Tailscale takes no * there: write`),
		refusedByAPI("a login tied to any domain's", rule("users", `["root", "localpart:*@*"]`), "/users/1", `users has "localpart:*@*", and Tailscale takes only the tailnet's own domains`),
		refusedByAPI("a host as a destination", rule("dst", `["web"]`), "/dst/0", `dst has "web", and Tailscale takes no host`),
		refusedByAPI("an empty name in acceptEnv", rule("acceptEnv", `["TERM", ""]`), "/acceptEnv/1", `acceptEnv has ""`),
		refusedByAPI("a checkPeriod that's no time", rule("action", `"check"`, "checkPeriod", `"abc"`), "/checkPeriod", "isn't a time"),
		refusedByAPI("a negative checkPeriod", rule("action", `"check"`, "checkPeriod", `"-1m"`), "/checkPeriod", "is negative"),
		refusedByAPI("a checkPeriod that's too long", rule("action", `"check"`, "checkPeriod", `"168h0m1s"`), "/checkPeriod", "is more than"),
		// The same checks, asked about other values: no tailnet has a domain with a *.
		refused("a checkPeriod in days", rule("action", `"check"`, "checkPeriod", `"7d"`), "/checkPeriod", "isn't a time"),
		refused("a login tied to any domain's, with a space", rule("users", `[" localpart:*@*"]`), "/users/0", "only the tailnet's own domains"),
		refused("a login tied to every domain under one", rule("users", `["localpart:*@*.example.com"]`), "/users/0", "only the tailnet's own domains"),
		refused("any domain's users", rule("src", `["alice@example.com", "user:*@*"]`), "/src/1", `src has "user:*@*", and Tailscale takes only the tailnet's own domains`),
		refused("a check from a user and a tag", rule("action", `"check"`, "src", `["alice@example.com", " tag:prod"]`), "/src/1", "takes no tag as the source of a check"),
		// The same, but for a null, which Go reads as an empty value.
		refused("a null rule", `null`, "/", "is null, and Tailscale needs an action and users in one"),
		refused("an empty rule", `{}`, "/", "has no action"),
		refused("a null action", rule("action", `null`), "/action", "action is null"),
		refused("a null src", rule("src", `null`), "/src", "has null for its src"),
		refused("a null dst", rule("dst", `null`), "/dst", "has null for its dst"),
		refused("a null account", rule("users", `[null]`), "/users/0", "users has null"),
		refused("a null in acceptEnv", rule("acceptEnv", `[null]`), "/acceptEnv/0", "acceptEnv has null"),
		refused("an account that's a space", rule("users", `[" "]`), "/users/0", `users has " "`),
		// Destinations its docs don't allow.
		refused("everything as a destination", rule("dst", `["*"]`), "/dst/0", "allow no wildcard"),
		refused("an address as a destination", rule("dst", `["100.64.0.10"]`), "/dst/0", "allow no address"),
		refused("a prefix as a destination", rule("dst", `["192.0.2.0/24"]`), "/dst/0", "allow no address"),
		refused("an IPv6 address as a destination", rule("dst", `["fd7a:115c:a1e0::22"]`), "/dst/0", "allow no address"),
		refused("a port", rule("dst", `["tag:prod:22"]`), "/dst/0", "with a port"),
		refused("every port", rule("dst", `["autogroup:self:*"]`), "/dst/0", "with a port"),
		refused("an address and a port", rule("dst", `["100.64.0.10:22"]`), "/dst/0", "with a port"),
		refused("a group and a port", rule("dst", `["group:eng:22"]`), "/dst/0", "with a port"),
		refused("another user as a destination", rule("dst", `["tag:prod", "bob@example.com"]`), "/dst/1", "isn't the rule's only source"),
		refused("one of two users as a destination", rule("src", `["alice@example.com", "bob@example.com"]`, "dst", `["bob@example.com"]`), "/dst/0", "isn't the rule's only source"),
		refused("a bare name as a destination", rule("dst", `["server"]`), "/dst/0", "give no such destination"),
		refused("an IP set as a destination", rule("dst", `["ipset:office"]`), "/dst/0", "give no such destination"),
		refused("a Service as a destination", rule("dst", `["svc:web"]`), "/dst/0", "give no such destination"),
		refused("an IP set whose name is a number", rule("dst", `["ipset:22"]`), "/dst/0", "give no such destination"),
		refused("an empty destination", rule("dst", `[""]`), "/dst/0", `dst has ""`),
		refused("a null destination", rule("dst", `[null]`), "/dst/0", "dst has null"),
	}
}
