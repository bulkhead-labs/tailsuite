package policy

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/login"
)

// What to write instead, for the reasons below. Each is a form Tailscale's
// policy file page gives, and none says there's no other.
const (
	sshActions  = "write accept or check"
	sshSrc      = "write whose devices may log in, such as a user, a group or a tag"
	sshCheckSrc = "write users or groups, or make the action accept"
	sshUsers    = "write accounts on the host, such as root, or autogroup:nonroot for any but root"
	sshDst      = "write a tag, autogroup:self, or one user who is also the rule's only source"
	sshDomain   = "write one of the tailnet's own domains"
)

// maxCheckPeriod is the longest checkPeriod Tailscale takes.
const maxCheckPeriod = 168 * time.Hour

// unreadableSSH gives add every place in an ssh rule that has a form in decision
// 0065's table of refusals: one that Tailscale's API is known to reject, a
// destination that its docs don't allow, or a login that starts as tailsuite's own
// SSH marker's do, which would pass for one (#221). It reads an action, a user, a
// source and a destination without the spaces around them, so those are no reason.
// Tailscale says no to some other forms too, such as a source of *, and 0065 says
// why they aren't here. Where an engine may not take one, its copy leaves the rule
// out.
func (f *File) unreadableSSH(add func(canonical, reason string)) {
	for i, r := range f.Policy.SSH {
		at := "/ssh/" + strconv.Itoa(i)
		if f.IsNull(at) {
			add(at, "the ssh rule is null, and Tailscale needs an action and users in one: write them, or remove it")
			continue
		}
		f.unreadableAction(at, r.Action, add)
		f.missingList(at, "src", r.Src, sshSrc, add)
		f.missingList(at, "dst", r.Dst, sshDst, add)
		f.unreadableUsers(at, r.Users, add)
		for j, s := range r.Src {
			entry := at + "/src/" + strconv.Itoa(j)
			switch {
			case anyDomain(s, "user:*@"):
				add(entry, "the ssh rule's src has "+f.quoted(entry, s)+noDomain)
			case strings.TrimSpace(r.Action) == "check" && KindOf(strings.TrimSpace(s), f.Policy.Hosts) == Tag:
				add(entry, "the ssh rule's src has "+f.quoted(entry, s)+", and Tailscale takes no tag as the source of a check: "+sshCheckSrc)
			}
		}
		for j, d := range r.Dst {
			if why := sshDestination(strings.TrimSpace(d), r.Src, f.Policy.Hosts); why != "" {
				add(at+"/dst/"+strconv.Itoa(j), "the ssh rule's dst has "+f.quoted(at+"/dst/"+strconv.Itoa(j), d)+why)
			}
		}
		for j, env := range r.AcceptEnv {
			if env == "" {
				add(at+"/acceptEnv/"+strconv.Itoa(j), "the ssh rule's acceptEnv has "+f.quoted(at+"/acceptEnv/"+strconv.Itoa(j), env)+", and Tailscale takes no empty name there; name a variable, or remove it")
			}
		}
		if why := checkPeriod(r.CheckPeriod); why != "" {
			add(at+"/checkPeriod", "the ssh rule's checkPeriod is "+strconv.Quote(r.CheckPeriod)+", "+why)
		}
	}
}

func (f *File) unreadableAction(at, action string, add func(canonical, reason string)) {
	_, given := f.FilePointer(at + "/action")
	switch strings.TrimSpace(action) {
	case "accept", "check":
	default:
		if !given {
			add(at, "the ssh rule has no action, and Tailscale needs one: "+sshActions)
			return
		}
		add(at+"/action", "the ssh rule's action is "+f.quoted(at+"/action", action)+", and Tailscale takes only accept and check: "+sshActions)
	}
}

// missingList is for a list that Tailscale needs a name in, and that has none: it
// isn't there, or it's empty or null.
func (f *File) missingList(at, field string, names []string, write string, add func(canonical, reason string)) {
	if len(names) > 0 {
		return
	}
	where, what := at, "has no "+field
	if _, given := f.FilePointer(at + "/" + field); given {
		where, what = at+"/"+field, "has an empty "+field+" list"
		if f.IsNull(where) {
			what = "has null for its " + field
		}
	}
	add(where, "the ssh rule "+what+", and Tailscale needs at least one: "+write)
}

func (f *File) unreadableUsers(at string, users []string, add func(canonical, reason string)) {
	f.missingList(at, "users", users, sshUsers, add)
	for j, u := range users {
		why := ""
		switch name := strings.TrimSpace(u); {
		case name == "":
			why = ", and Tailscale takes no empty name there: " + sshUsers
		case name == "*":
			why = ", and Tailscale takes no * there: " + sshUsers
		case anyDomain(u, "localpart:*@"):
			why = noDomain
		case strings.HasPrefix(name, login.MarkerPrefix):
			why = ", and tailsuite keeps the names that start with " + login.MarkerPrefix + " for itself: give the account another name"
		default:
			continue
		}
		entry := at + "/users/" + strconv.Itoa(j)
		add(entry, "the ssh rule's users has "+f.quoted(entry, u)+why)
	}
}

// noDomain is what's wrong with a name that anyDomain finds.
const noDomain = ", and Tailscale takes only the tailnet's own domains there, never a *: " + sshDomain

// anyDomain says whether a name is a form for a whole domain, such as
// localpart:*@<domain>, with a * in its domain. Tailscale's API rejects a domain
// that isn't the tailnet's, and none has a * in it.
func anyDomain(name, form string) bool {
	domain, ok := strings.CutPrefix(strings.TrimSpace(name), form)
	return ok && strings.Contains(domain, "*")
}

// quoted is a value as a reason shows it: null when that's what's written.
func (f *File) quoted(at, value string) string {
	if f.IsNull(at) {
		return "null"
	}
	return strconv.Quote(value)
}

// sshDestination says what's wrong with an ssh rule's destination, or "". An
// autogroup or a group with no port is never wrong here: Tailscale's docs disagree
// about which it takes. Nor is a tag with an odd name, which nobody has asked its API
// about.
func sshDestination(dst string, src []string, hosts map[string]string) string {
	kind, name := KindOf(dst, hosts), dst
	switch kind {
	case Tag, Autogroup, Group, IPSet:
		_, name, _ = strings.Cut(dst, ":")
		name = "-" + name // so tag:22 is a tag, whose name is a number
	}
	switch {
	case kind != Address && portSuffix.MatchString(name):
		return ", with a port, and an ssh rule takes none: Tailscale SSH is only on port 22"
	case kind == Tag || kind == Autogroup || kind == Group:
		return ""
	case kind == User:
		if slices.ContainsFunc(src, func(s string) bool { return !strings.EqualFold(strings.TrimSpace(s), dst) }) {
			return ", a user who isn't the rule's only source: " + sshDst
		}
		return ""
	case kind == Wildcard:
		return ", and Tailscale's docs allow no wildcard there: " + sshDst
	case kind == Host:
		return ", and Tailscale takes no host there: " + sshDst
	case kind == Address:
		return ", and Tailscale's docs allow no address there: " + sshDst
	}
	return ", and Tailscale's docs give no such destination: " + sshDst
}

// checkPeriod says what's wrong with an ssh rule's checkPeriod, or "". The
// docs' shortest is a minute, and Tailscale saves shorter ones. An empty one,
// or one in another case or with spaces, isn't known to be wrong.
func checkPeriod(period string) string {
	period = strings.TrimSpace(period)
	if period == "" || strings.EqualFold(period, "always") {
		return ""
	}
	const form = "write it as in 20h, up to 168h, or always"
	switch d, err := time.ParseDuration(period); {
	case err != nil:
		return "which isn't a time Tailscale can read: " + form
	case d < 0:
		return "which is negative: " + form
	case d > maxCheckPeriod:
		return "which is more than Tailscale's longest: " + form
	}
	return ""
}
