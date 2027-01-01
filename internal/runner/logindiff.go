package runner

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// LoginDiff is what a change does to who can log in over Tailscale SSH: the login
// tables (0074) of two versions of a project, compared login by login. A login is
// never a path, so nothing here is in the diff's own summary.
type LoginDiff struct {
	// Title is Summary as a sentence, and says when one version's ssh rules were tried
	// on nothing. With no Summary, it says why no login was compared.
	Title string `json:"title"`
	// Accounts and Ordinary are as on Logins, and the same for both versions.
	Accounts []string `json:"accounts,omitempty"`
	Ordinary string   `json:"ordinary,omitempty"`
	// NoServer says that a version has ssh rules, and that neither has an SSH server
	// to try them on.
	NoServer bool `json:"noServer,omitempty"`
	// Summary is nil when neither version has a login to try, so it can't read as
	// nothing having changed.
	Summary *LoginDiffSummary `json:"summary,omitempty"`
	// Cells is every login either version has: by server, account in Accounts'
	// order, and source.
	Cells []DiffLogin `json:"cells"`
}

// LoginDiffSummary counts the SSH logins by what they did.
type LoginDiffSummary struct {
	DiffSummary
	// CheckDropped and CheckAdded are those that got in with a check in one version,
	// and without one in the other. They neither open nor close: there's a way in on
	// both sides.
	CheckDropped int `json:"checkDropped"`
	CheckAdded   int `json:"checkAdded"`
}

func (s *LoginDiffSummary) count(c Change) {
	switch c {
	case ChangeCheckDropped:
		s.CheckDropped++
	case ChangeCheckAdded:
		s.CheckAdded++
	default:
		s.DiffSummary.count(c)
	}
}

// DiffLogin is one login, and what it did. From, To and Login are its key.
type DiffLogin struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Login string `json:"login"`
	// Change is the only verdict. A login that was refused in both versions is
	// unchanged, wherever each refused it.
	Change Change `json:"change"`
	// Base and Now are the tables' own cells, evidence included. A version without
	// the login has none.
	Base *LoginResult `json:"base,omitempty"`
	Now  *LoginResult `json:"now,omitempty"`
}

// diffLogins compares the two versions' logins. It's nil when there's nothing to say:
// no SSH server and no ssh rule in either. A table with a login missing, or two that
// tried different accounts, is an error.
func diffLogins(base, now DiffSide) (*LoginDiff, error) {
	if err := errors.Join(wholeTable("the base's", base), wholeTable("this version's", now)); err != nil {
		return nil, err
	}
	var tables []*Logins
	for _, s := range []DiffSide{base, now} {
		if l := s.Run.Logins; l != nil && len(l.Cells) > 0 {
			tables = append(tables, l)
		}
	}
	d := &LoginDiff{Cells: []DiffLogin{}}
	if len(tables) == 0 {
		switch {
		case servers(base.Lab)+servers(now.Lab) > 0:
			d.Title = "No SSH login to compare: that takes two devices, and ssh: true on one of them in lab.yaml"
		case base.noServer() || now.noServer():
			d.NoServer = true
			d.Title = "SSH logins weren't compared: no device has ssh: true in either version's lab.yaml, so a change to the policy's ssh rules isn't seen here"
		default:
			return nil, nil
		}
		return d, nil
	}
	first, last := tables[0], tables[len(tables)-1]
	if !slices.Equal(first.Accounts, last.Accounts) || first.Ordinary != last.Ordinary {
		return nil, fmt.Errorf("the base's SSH logins were as %s and this version's as %s, so they can't be compared", listed(first.Accounts), listed(last.Accounts))
	}
	d.Accounts, d.Ordinary, d.Summary = last.Accounts, last.Ordinary, &LoginDiffSummary{}

	type key struct{ from, to, login string }
	logins := map[key]*DiffLogin{}
	add := func(l *Logins, side func(*DiffLogin) **LoginResult) error {
		if l == nil {
			return nil
		}
		for i := range l.Cells {
			c := &l.Cells[i]
			k := key{c.From, c.To, c.Login}
			if logins[k] == nil {
				logins[k] = &DiffLogin{From: c.From, To: c.To, Login: c.Login}
			}
			cell := side(logins[k])
			if *cell != nil {
				return fmt.Errorf("%s has two results", logins[k].name())
			}
			*cell = c
		}
		return nil
	}
	if err := errors.Join(
		add(base.Run.Logins, func(l *DiffLogin) **LoginResult { return &l.Base }),
		add(now.Run.Logins, func(l *DiffLogin) **LoginResult { return &l.Now }),
	); err != nil {
		return nil, err
	}
	for _, l := range logins {
		l.Change = loginChange(l.Base, l.Now)
		d.Summary.count(l.Change)
		d.Cells = append(d.Cells, *l)
	}
	slices.SortFunc(d.Cells, func(a, b DiffLogin) int {
		return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(slices.Index(d.Accounts, a.Login), slices.Index(d.Accounts, b.Login)), cmp.Compare(a.From, b.From))
	})
	d.Title = d.Summary.title(diffWords{one: "SSH login", many: "SSH logins", oneSided: d.oneSided, dropped: d.Summary.CheckDropped, added: d.Summary.CheckAdded}) +
		untried("The base's ssh rules", "the base", base) + untried("This version's ssh rules", "this version", now)
	return d, nil
}

// noServer says that a version has ssh rules, and no SSH server to try them on.
func (s DiffSide) noServer() bool { return s.Run.Logins != nil && s.Run.Logins.NoServer }

// untried ends the title when the other version's logins were tried and none was on
// this one, though its policy may let somebody in. Without it, a change that takes the
// last ssh: true away and opens the ssh rules would say nothing of those rules.
func untried(rules, version string, s DiffSide) string {
	switch {
	case s.noServer():
		return ". " + rules + " weren't tried: no device has ssh: true in its lab.yaml"
	case servers(s.Lab) > 0 && len(s.Lab.Devices) == 1:
		return ". No login was tried on " + version + ": that takes two devices, and its lab.yaml has one"
	}
	return ""
}

// wholeTable is an error unless a version's run has a login for each server, each
// other device and each account: one that's missing would read as one that the
// version doesn't have.
func wholeTable(whose string, s DiffSide) error {
	want := servers(s.Lab) * (len(s.Lab.Devices) - 1)
	l, got := s.Run.Logins, 0
	if l != nil {
		got = len(l.Cells)
		want *= max(1, len(l.Accounts))
	}
	if got != want {
		return fmt.Errorf("%s SSH logins aren't all there, so they can't be compared", whose)
	}
	return nil
}

// servers counts the devices that lab.yaml gives Tailscale's SSH server.
func servers(lab project.Lab) int {
	n := 0
	for _, d := range lab.Devices {
		if d.SSH {
			n++
		}
	}
	return n
}

// loginChange says what a login did. Only one that got in, that was asked for a check
// or that the policy is shown to have refused compares. Any other, one that this version
// has never heard of included, doesn't. Whoever is asked for a check may get in, so
// beside a refusal it opens or closes (0075).
func loginChange(base, now *LoginResult) Change {
	c := changeOf(base, now, (*LoginResult).proven, func(l *LoginResult) bool { return l.came() == loginIn || l.came() == loginCheck })
	if c != ChangeNone {
		return c
	}
	switch was, is := base.came() == loginCheck, now.came() == loginCheck; {
	case was && !is && now.came() == loginIn:
		return ChangeCheckDropped
	case is && !was && base.came() == loginIn:
		return ChangeCheckAdded
	}
	return ChangeNone
}

// proven says whether the login shows what the policy does.
func (l *LoginResult) proven() bool {
	switch l.came() {
	case loginIn, loginCheck, stoppedAtSSH, stoppedAtNetwork:
		return true
	}
	return false
}

// name says a login as a person would: laptop -> server as root.
func (l DiffLogin) name() string {
	return OneLine(l.From) + " -> " + OneLine(l.To) + " as " + OneLine(l.Login)
}

// only is the result of a login that one version has.
func (l DiffLogin) only() *LoginResult {
	if l.Now != nil {
		return l.Now
	}
	return l.Base
}

func (d *LoginDiff) of(c Change) []DiffLogin {
	return slices.DeleteFunc(slices.Clone(d.Cells), func(l DiffLogin) bool { return l.Change != c })
}

// oneSided counts the accepted logins that only one version has, and says how many
// were asked for a check or weren't proven, so that none of those can pass for refused.
func (d *LoginDiff) oneSided(c Change) string {
	in, check, unproven := 0, 0, 0
	for _, l := range d.of(c) {
		switch {
		case !l.only().proven():
			unproven++
		case l.only().came() == loginIn:
			in++
		case l.only().came() == loginCheck:
			check++
		}
	}
	out := fmt.Sprintf("%d accepted", in)
	if check > 0 {
		out += fmt.Sprintf(", %d asked for a check", check)
	}
	if unproven > 0 {
		out += fmt.Sprintf(", %d not proven", unproven)
	}
	return out
}

// saidLogin is what came of a login in one version, and why when it isn't proven.
func saidLogin(l *LoginResult) string {
	for _, g := range loginGroups {
		if g.came == l.came() && g.came != loginUnproven {
			return g.words
		}
	}
	state := LoginUnknown
	if l.State == LoginRefused {
		state = LoginRefused
	}
	if l.Reason == "" {
		return string(state)
	}
	return string(state) + ": " + OneLine(l.Reason)
}

// changed is a login under its change, which says where the way in has a check.
type changed struct{ DiffLogin }

func (l changed) name() string {
	switch {
	case l.Change == ChangeOpens && l.Now.came() == loginCheck:
		return l.DiffLogin.name() + " (now asks for a check)"
	case l.Change == ChangeCloses && l.Base.came() == loginCheck:
		return l.DiffLogin.name() + " (asked for a check)"
	}
	return l.DiffLogin.name()
}

// lines are what a diff says of the logins right after its paths: the title, each that
// opens, closes, or loses or gains a check, and which accounts were tried. A cut page
// keeps all but those that close or gain a check.
func (d *LoginDiff) lines() []pageLine {
	out := []pageLine{{"", 0}, {OneLine(d.Title), 0}}
	if d.Summary == nil {
		return out
	}
	all := make([]changed, len(d.Cells))
	for i, l := range d.Cells {
		all[i] = changed{l}
	}
	out = append(out, changeLines(all, func(l changed) Change { return l.Change })...)
	accounts := slices.Clone(d.Accounts)
	for i, a := range accounts {
		if a == d.Ordinary {
			accounts[i] += " (the name tailsuite gives to an ordinary account)"
		}
	}
	out = append(out, pageLine{"The accounts of these logins: " + listed(accounts) + ".", 0})
	if slices.ContainsFunc(d.Cells, func(l DiffLogin) bool {
		return l.Base != nil && l.Base.proven() || l.Now != nil && l.Now.proven()
	}) {
		out = append(out, pageLine{"They're the lab's own, so this says what the policy did, not that your server has the account.", 0})
	}
	return out
}

// writeRest writes the logins that couldn't be compared, by reason, and those that
// one version alone has, the accepted ones first.
func (d *LoginDiff) writeRest(b *strings.Builder) {
	if logins := d.of(ChangeNotCompared); len(logins) > 0 {
		b.WriteString("\nSSH logins that couldn't be compared (never counted as unchanged):\n")
		writeNotCompared(b, logins, func(l DiffLogin) (base, now string) { return saidLogin(l.Base), saidLogin(l.Now) })
	}
	for _, side := range []struct {
		change Change
		where  string
	}{{ChangeOnlyNow, "this version"}, {ChangeOnlyBase, "the base"}} {
		logins := d.of(side.change)
		if len(logins) == 0 {
			continue
		}
		b.WriteString("\nSSH logins only in " + side.where + ", so there's nothing to compare with:\n")
		groups := grouped(logins, func(l DiffLogin) string { return saidLogin(l.only()) })
		rank := func(g group[DiffLogin]) int {
			return slices.IndexFunc(loginGroups, func(w struct{ came, words string }) bool { return w.came == g.paths[0].only().came() })
		}
		slices.SortStableFunc(groups, func(x, y group[DiffLogin]) int { return cmp.Compare(rank(x), rank(y)) })
		for _, g := range groups {
			capped(b, g.paths, "  ")
			b.WriteString("          " + g.why + "\n")
		}
	}
}
