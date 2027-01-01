package runner

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// LoginState is what became of one login of the table (0074).
type LoginState string

// The five states. A login of the table has no expectation, so it never passes or
// fails.
const (
	// LoginAccepted: the SSH server let the login in, as an ssh rule says.
	LoginAccepted LoginState = "accepted"
	// LoginCheck: the SSH server asked for an SSH check, as an ssh rule says. Nobody
	// completes it, so it's neither accepted nor denied (0075).
	LoginCheck LoginState = "check"
	// LoginDenied: the policy is shown to have refused it, where StoppedAt says, by
	// what a passing deny test needs. It isn't called refused, which would differ
	// from REFUSED only by its case.
	LoginDenied LoginState = "denied"
	// LoginUnknown: the lab couldn't show any of these.
	LoginUnknown LoginState = "UNKNOWN"
	// LoginRefused: a rule that the lab can't show could be about the login, or the
	// engine has no SSH logins. It wasn't tried.
	LoginRefused LoginState = "REFUSED"
)

// Logins is who could log in to which SSH server: every device, on every other one
// with ssh: true, as each account.
type Logins struct {
	// Accounts are the ones tried: root first, then Ordinary, then those that the
	// policy or a test names.
	Accounts []string `json:"accounts,omitempty"`
	// Ordinary is the account among them that nobody named.
	Ordinary string `json:"ordinary,omitempty"`
	// Cells are sorted by server, account in Accounts' order, and source.
	Cells []LoginResult `json:"cells"`
	// Skipped says why the run left the table out, as a matrix's does.
	Skipped   string      `json:"skipped,omitempty"`
	SkippedBy *suite.Skip `json:"skippedBy,omitempty"`
	// NoServer says the policy has ssh rules, and no device has an SSH server to
	// try them on.
	NoServer bool `json:"noServer,omitempty"`
	// Summary is nil when nothing was planned, so it can't read as nobody let in.
	Summary *LoginSummary `json:"summary,omitempty"`
}

// LoginSummary counts the logins by state, and the denied ones by where.
type LoginSummary struct {
	Accepted        int `json:"accepted"`
	Check           int `json:"check"`
	DeniedAtSSH     int `json:"deniedAtSSH"`
	DeniedAtNetwork int `json:"deniedAtNetwork"`
	Unknown         int `json:"unknown"`
	Refused         int `json:"refused"`
}

func (s LoginSummary) denied() int   { return s.DeniedAtSSH + s.DeniedAtNetwork }
func (s LoginSummary) unproven() int { return s.Unknown + s.Refused }

// LoginResult is one login. From, To and Login are its key.
type LoginResult struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Login string `json:"login"`
	// State is the only verdict. On an UNKNOWN one, Outcome decides nothing.
	State LoginState `json:"state"`
	// StoppedAt is where a denied login was refused, network or ssh. Every denied
	// one has it, and no other.
	StoppedAt string `json:"stoppedAt,omitempty"`
	// Cause is why a login is UNKNOWN or REFUSED: engine, unclear-name, tofu, moved,
	// unproved, out-of-time, or one of a half's causes.
	Cause    string             `json:"cause,omitempty"`
	Reason   string             `json:"reason,omitempty"`
	Refusals []suite.Refusal    `json:"refusals,omitempty"`
	Outcome  *agent.ProbeResult `json:"outcome,omitempty"`
	// Control is the positive control behind a denied login or a check, or the one that
	// didn't answer (control-dead).
	Control *Control `json:"control,omitempty"`

	pair suite.PlannedPair
}

// Where a login of the table ended up. Every count and every sentence goes by
// this, so that none can take an unproven one for anything else.
const (
	loginIn       = "in"
	loginCheck    = "check"
	loginUnproven = "unproven"
	// Or stoppedAtSSH, or stoppedAtNetwork.
)

// came is where the login ended up. A state that this version doesn't know, or a
// denied one that doesn't say where, wasn't proven.
func (l LoginResult) came() string {
	switch {
	case l.State == LoginAccepted:
		return loginIn
	case l.State == LoginCheck:
		return loginCheck
	case l.State == LoginDenied && (l.StoppedAt == stoppedAtSSH || l.StoppedAt == stoppedAtNetwork):
		return l.StoppedAt
	}
	return loginUnproven
}

// claims says whether the login's state says what the server did, whatever else it has:
// that's what has to be taken back when the lab can't be vouched for.
func (l LoginResult) claims() bool {
	return l.State == LoginAccepted || l.State == LoginCheck || l.State == LoginDenied
}

// newLogins is a planned table's result before any login is tried. Those that the
// lab can't show are REFUSED already.
func newLogins(planned *suite.Logins) *Logins {
	l := &Logins{Accounts: planned.Accounts, Ordinary: planned.Ordinary, Cells: make([]LoginResult, len(planned.Cells)),
		Skipped: planned.Skipped, SkippedBy: planned.SkippedBy, NoServer: planned.NoServer}
	for i, c := range planned.Cells {
		l.Cells[i] = LoginResult{From: c.From, To: c.To, Login: c.As, State: LoginUnknown, pair: c.PlannedPair}
		if n := c.Needs; len(n.Refused) > 0 {
			l.Cells[i].State, l.Cells[i].Cause, l.Cells[i].Reason, l.Cells[i].Refusals = LoginRefused, n.Cause(), strings.Join(n.Refused, "; "), n.Refusals
		}
	}
	return l
}

// loginTable tries every login that the lab can show, and takes back what it can't
// vouch for afterwards. Like the matrix, it has no error of its own. It's the run's
// last phase, so nothing else in the run can be touched by it. A lab already unproved, for the reason given, is sent
// nothing.
func (r *runner) loginTable(ctx context.Context, planned *suite.Logins, prog *progress, unproved string) (l *Logins, warnings []string) {
	l = newLogins(planned)
	if len(l.Cells) == 0 {
		return l, nil
	}
	defer l.count()
	// They start in the accounts' order, so that root is tried on every server before
	// the time can run out.
	var todo []int
	for _, as := range l.Accounts {
		for i, c := range l.Cells {
			if c.Login == as && c.State != LoginRefused {
				todo = append(todo, i)
			}
		}
	}
	for range len(l.Cells) - len(todo) {
		prog.one()
	}
	if len(todo) == 0 {
		return l, nil
	}
	const what = "the login table"
	limit, late := r.phaseTime(ctx, what)
	cause, why := "unproved", unproved
	if why == "" && limit <= 0 {
		cause, why = "out-of-time", late
	}
	if why != "" {
		for _, i := range todo {
			l.Cells[i].notProven(cause, why)
			prog.one()
		}
		return l, nil
	}
	if r.cfg.LoginsStart != nil {
		r.cfg.LoginsStart(len(todo), limit)
	}

	phase, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	warnings = r.makeTableAccounts(phase, l.Cells, todo)
	sem := make(chan struct{}, r.cfg.matrixParallel)
	var wg sync.WaitGroup
	for _, i := range todo {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			defer prog.one()
			c := &l.Cells[i]
			if phase.Err() != nil {
				c.notProven("out-of-time", late)
				return
			}
			h, cut := r.login(phase, c.pair, c.Login), ""
			if phase.Err() != nil {
				cut = late
			}
			c.settle(h, cut)
		})
	}
	wg.Wait()

	moved, unchecked, replaced := r.recheck(ctx, what, "logins")
	for i := range l.Cells {
		c := &l.Cells[i]
		switch why, ok := moved[c.To]; {
		case ok:
			c.notProven("moved", why)
		case !c.claims(): // it keeps its own reason
		case unchecked != "":
			c.notProven("out-of-time", unchecked)
		case replaced != nil:
			c.notProven("unproved", notUnderThisPolicy(replaced))
		}
	}
	return l, warnings
}

// makeTableAccounts has each server's agent make the accounts that the table needs
// and the tests didn't. What goes wrong costs only the logins as those accounts: a run that needs none of them for a test must not fail
// for want of one.
func (r *runner) makeTableAccounts(ctx context.Context, cells []LoginResult, todo []int) (warnings []string) {
	need := map[string][]string{}
	var servers []string
	for _, i := range todo {
		c := cells[i]
		if _, asked := r.accounts[c.To][c.Login]; asked || slices.Contains(need[c.To], c.Login) {
			continue
		}
		if need[c.To] == nil {
			servers = append(servers, c.To)
		}
		need[c.To] = append(need[c.To], c.Login)
	}
	slices.Sort(servers)
	warnings, r.unsaid = r.askAccounts(ctx, servers, func(server string) []string { return need[server] })
	if ctx.Err() != nil {
		return warnings // the logins say that time ran out
	}
	for _, name := range servers {
		if err := r.unsaid[name]; err != nil {
			n := len(need[name])
			warnings = append(warnings, fmt.Sprintf("the lab couldn't say whether %s has the %s %s, so no login as %s is tried there: %v",
				name, plural(n, "account", "accounts"), strings.Join(need[name], ", "), plural(n, "it", "them"), err))
		}
	}
	return warnings
}

// settle turns what came of a login into its state. Denied asks for all of it: the
// half was blocked, it says where, and its control answered. A check asks for its
// control too. late, unless it's empty, says that time ran out before the login came
// back, and what that cut short looks like a failed probe or a dead control. One that
// has its evidence keeps it.
func (l *LoginResult) settle(h HalfResult, late string) {
	l.Outcome = h.Outcome
	switch {
	case h.Saw == sawReached:
		l.State = LoginAccepted
	case h.Saw == sawBlocked && (h.StoppedAt == stoppedAtSSH || h.StoppedAt == stoppedAtNetwork) && h.Control != nil && h.Control.Alive:
		l.State, l.StoppedAt, l.Control = LoginDenied, h.StoppedAt, h.Control
	case h.Saw == sawCheck && h.Control != nil && h.Control.Alive:
		l.State, l.Control = LoginCheck, h.Control
	case late != "":
		l.notProven("out-of-time", late)
	case h.Saw == sawBlocked:
		l.State, l.Cause, l.Reason, l.Control = LoginUnknown, "control-dead", "refused, and nothing shows that the policy did it", h.Control
	case h.Saw == sawCheck:
		l.State, l.Cause, l.Reason, l.Control = LoginUnknown, "control-dead", "a check was asked for, and nothing shows that this server asked", h.Control
	default:
		l.State, l.Cause, l.Reason, l.Control = LoginUnknown, h.Cause, h.Reason, h.Control
	}
}

// notProven takes back what the login says, or stands for one that was never tried.
// A REFUSED one stays so: its reason holds whatever happened since.
func (l *LoginResult) notProven(cause, reason string) {
	if l.State == LoginRefused {
		return
	}
	l.State, l.Cause, l.Reason = LoginUnknown, cause, reason
	l.StoppedAt, l.Control = "", nil
}

// unprove takes back every login that was proven, for the reason given.
func (l *Logins) unprove(reason string) {
	for i := range l.Cells {
		if c := &l.Cells[i]; c.claims() {
			c.notProven("unproved", reason)
		}
	}
	l.count()
}

// count sums the logins, when any was planned.
func (l *Logins) count() {
	if len(l.Cells) == 0 {
		return
	}
	s := LoginSummary{}
	for _, c := range l.Cells {
		switch c.came() {
		case loginIn:
			s.Accepted++
		case loginCheck:
			s.Check++
		case stoppedAtSSH:
			s.DeniedAtSSH++
		case stoppedAtNetwork:
			s.DeniedAtNetwork++
		default:
			if c.State == LoginRefused {
				s.Refused++
			} else {
				s.Unknown++
			}
		}
	}
	l.Summary = &s
}

// refuseLogins is the table of a run no lab can stand in for: every login is
// REFUSED, for the reason given.
func refuseLogins(planned *suite.Logins, reason string) *Logins {
	l := newLogins(planned)
	for i := range l.Cells {
		c := &l.Cells[i]
		c.State, c.Cause, c.Reason, c.Refusals = LoginRefused, causeTofu, reason, nil
	}
	l.count()
	return l
}
