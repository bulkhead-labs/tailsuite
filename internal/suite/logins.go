package suite

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Which logins a test can try, which ssh rules could be about one, and which
// accounts a run needs (#221).

// nonroot, in an ssh rule's users, is every account but root.
const nonroot = "autogroup:nonroot"

// ownName is the form of a login tied to the source's own: localpart:*@ and one
// of the tailnet's domains.
var ownName = regexp.MustCompile(`^localpart:\*@[A-Za-z0-9.-]+$`)

const accountForm = `a lower-case letter or _, then up to 31 of a-z, 0-9, ".", "_" and "-"`

// loginProblem says what's wrong with a login that a test names, or "" when it's
// one account's name, or tied to the source's own login, which each engine's
// capabilities speak for.
func loginProblem(name string) string {
	switch {
	case login.CanBeAccount(name) || ownName.MatchString(name):
		return ""
	case strings.HasPrefix(strings.TrimSpace(name), login.MarkerPrefix):
		return fmt.Sprintf("its login is %s, and tailsuite keeps the names that start with %s for itself: write another account's name, such as deploy", quoteOdd(name), login.MarkerPrefix)
	case name == nonroot:
		return "its login is " + nonroot + ", which is every account but root: write one of them, such as deploy"
	}
	return fmt.Sprintf("its login is %s, and the lab can't make an account with that name, or can't tell whose it is: write an account's name, such as root or deploy (%s)", quoteOdd(name), accountForm)
}

// usersReading is how an ssh rule's users read against one login.
type usersReading struct {
	// could says the rule could be about the login. What can't be told could.
	could bool
	// ownName is the entry that ties a login to the source's own, if one does.
	ownName string
	// why says which entry can't be read, and what to write instead, or "".
	why string
}

// readUsers reads an ssh rule's users against a login. An entry that isn't an
// account's name, nor a form Tailscale gives, may be about any login: nobody can
// tell which.
func readUsers(users []string, name string) usersReading {
	// A list with nobody in it refuses the run before this is asked, and a login
	// that isn't one account could be any.
	out := usersReading{could: len(users) == 0 || !login.CanBeAccount(name)}
	for _, u := range users {
		switch {
		case u == name && login.CanBeAccount(u):
			out.could = true
		case login.CanBeAccount(u): // somebody else's
		case u == nonroot:
			out.could = out.could || name != "root"
		case ownName.MatchString(u):
			out.could, out.ownName = true, u
		default:
			out.could = true
			if out.why == "" {
				out.why = fmt.Sprintf("has %s in its users, and the lab can't make an account with that name, or can't tell whose it is: write an account's name, such as root or deploy (%s), or %s", quoteOdd(u), accountForm, nonroot)
			}
		}
	}
	return out
}

// reachesOwn says whether an ssh rule could let one of a user's devices log in to
// another that its dst doesn't name. One with a localpart: login could, when its src
// may name both. headscale 0.29.6 gives such a rule to the source's own devices too,
// for every login in it (compileSSHPolicy, "Self-access"). Tailscale's control plane
// gives it to the source device, and nobody has shown it with a user's second one
// (0067). It's the only way that a rule headscale compiles lets in more than it
// says. However odd the entry, it's one: headscale takes spaces around it, and any
// domain. A tagged device is nobody's own, and a rule for nobody reaches nobody.
func (pl *Planner) reachesOwn(r rule, p Pair) bool {
	from, isFrom := pl.t.Device(p.From)
	to, isTo := pl.t.Device(p.To)
	return isFrom && isTo && len(to.Tags) == 0 && sameUser(from, to).Naming != NamesNot && len(r.dst.names) > 0 &&
		slices.ContainsFunc(pl.t.Policy.Policy.SSH[r.index].Users, func(u string) bool { return strings.HasPrefix(strings.TrimSpace(u), "localpart:") }) &&
		pl.side(r.src, AsSource, p.From).Naming != NamesNot && pl.side(r.src, AsSource, p.To).Naming != NamesNot
}

// changeReachesOwn is changeTouches for the devices that only reachesOwn finds.
func (pl *Planner) changeReachesOwn(c engine.Change, p Pair) bool {
	i, ok := pl.sshRuleAt(c.Pointer)
	return ok && pl.reachesOwn(pl.sshRule(i), p)
}

// asksForACheck says whether an ssh rule holds a login up until its user signs in
// again, or could: only a check has a checkPeriod.
func asksForACheck(r policy.SSHRule) bool {
	return strings.TrimSpace(r.Action) != "accept" || r.CheckPeriod != ""
}

// sshRuleAt is the index of the ssh rule that a place is in, given in the file's
// own spelling.
func (pl *Planner) sshRuleAt(at string) (int, bool) {
	if pl.t.Policy == nil {
		return 0, false
	}
	rest, ok := strings.CutPrefix(at, pl.filePointer("/ssh")+"/")
	if !ok {
		return 0, false
	}
	index, _, _ := strings.Cut(rest, "/")
	i, err := strconv.Atoi(index)
	return i, err == nil && i >= 0 && i < len(pl.t.Policy.Policy.SSH)
}

// Accounts are the accounts that a run's SSH servers need, sorted: every plain
// login in the policy's ssh rules and sshTests, and in the run's tests. A form
// such as autogroup:nonroot makes none: it lets in the ones that tests name.
func Accounts(f *policy.File, tests []Planned) []string {
	var names []string
	if f != nil {
		for _, r := range f.Policy.SSH {
			names = append(names, r.Users...)
		}
		for _, t := range f.Policy.SSHTests {
			names = slices.Concat(names, t.Accept, t.Check, t.Deny)
		}
	}
	for _, t := range tests {
		names = append(names, t.SSH)
	}
	names = slices.DeleteFunc(names, func(n string) bool { return !login.CanBeAccount(n) })
	slices.Sort(names)
	return slices.Compact(names)
}
