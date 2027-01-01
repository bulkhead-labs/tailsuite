package runner

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// SSH logins (#221). A login is accepted, held up by an SSH check (0075), refused by
// the policy, or not proven. One refusal text covers a rule that turns the login down, a policy that hasn't
// come yet and, under autogroup:nonroot, an account that isn't there. So a
// refusal counts only once everything but the policy is ruled out.

// sshPort is the only port that Tailscale's SSH server is on.
const sshPort = 22

// Where a login was refused, as HalfResult.StoppedAt says.
const (
	stoppedAtNetwork = "network" // no connection: no rule opens port 22
	stoppedAtSSH     = "ssh"     // the server answered, and turned the login down
)

// causeRulesDiffer is a login that the server decided in another way than the
// policy's ssh rules do, as the planner reads them (suite.Needs.SSHRules). The
// engine compiles those rules, and one that it takes for more or less than it says
// would otherwise decide a result (0067). Only the planner's reading of a pair that
// isn't REFUSED is exact enough for this, autogroup:self as the source's own
// devices included (0072).
const causeRulesDiffer = "ssh-rules-differ"

// tried says whether the run will try a planned login on a pair.
func (r *runner) tried(pt suite.Planned, pp suite.PlannedPair) bool {
	return pt.SSH != "" && pt.Skipped == "" && pt.Unknown == "" && len(pp.Needs.Refused) == 0 && r.nodes[pp.To].SSH
}

// makeAccounts asks each SSH server's agent, all at once, to make sure it has the
// accounts that the policy and the tests name, when a login will be tried at all.
// It returns a warning for each that can't be made: nobody then tries it. No
// answer is an error, as for the listeners: the lab can't be driven.
func (r *runner) makeAccounts(ctx context.Context, planned []suite.Planned) (warnings []string, err error) {
	if !slices.ContainsFunc(planned, func(pt suite.Planned) bool {
		return slices.ContainsFunc(pt.Pairs, func(pp suite.PlannedPair) bool { return r.tried(pt, pp) })
	}) {
		return nil, nil
	}
	names := suite.Accounts(r.cfg.Project.Tailnet.Policy, planned)
	servers := slices.DeleteFunc(r.names(), func(name string) bool { return !r.nodes[name].SSH })
	warnings, errs := r.askAccounts(ctx, servers, func(string) []string { return names })
	for _, name := range servers {
		if err := errs[name]; err != nil {
			return nil, fmt.Errorf("runner: making %s's accounts: %w", name, err)
		}
	}
	return warnings, nil
}

// askAccounts asks each of these servers' agents, all at once, to make sure it has
// the accounts that names gives for it, and notes in accounts what it says of each.
// It returns a warning for each that can't be made, and an error for each server
// whose agent didn't say.
func (r *runner) askAccounts(ctx context.Context, servers []string, names func(server string) []string) (warnings []string, unsaid map[string]error) {
	made, errs := make([][]agent.Account, len(servers)), make([]error, len(servers))
	var wg sync.WaitGroup
	for i, name := range servers {
		wg.Go(func() {
			ask := names(name)
			errs[i] = r.ask(ctx, agentOf(name), answerWait, func(ctx context.Context) error {
				var err error
				made[i], err = r.sessions[name].MakeAccounts(ctx, ask)
				return err
			})
		})
	}
	wg.Wait()
	unsaid = map[string]error{}
	for i, name := range servers {
		if errs[i] != nil {
			unsaid[name] = errs[i]
			continue
		}
		if r.accounts[name] == nil {
			r.accounts[name] = map[string]agent.Account{}
		}
		for _, a := range made[i] {
			r.accounts[name][a.Name] = a
			if !a.Exists {
				warnings = append(warnings, fmt.Sprintf("the lab couldn't make the account %s on %s, so no login as it is tried there: %s", a.Name, name, a.Detail))
			}
		}
	}
	return warnings, unsaid
}

// tryLogin tries one login on a device's SSH server. A probe with no login only
// reads the server's first line, and reports a success for that. So whatever
// isn't an account's name, an empty one above all, is an error here and is never
// sent.
func (r *runner) tryLogin(ctx context.Context, from, to, user string) (agent.ProbeResult, error) {
	if !login.CanBeAccount(user) {
		return agent.ProbeResult{}, fmt.Errorf("%q isn't a login that can be tried", user)
	}
	return r.send(ctx, from, to, agent.ProbeSpec{Proto: agent.ProtoSSH, Port: sshPort, User: user})
}

// login tries a pair's login, and says what came of it. It's reached when the
// server let it in, check when the server asked for an SSH check, and blocked, with
// where, when the policy is shown to have refused it. Each time, what the server did
// has to be what the policy's ssh rules say. No answer needs no such look: that's the
// network rules' doing, and the server's own filter is read for them.
func (r *runner) login(ctx context.Context, pp suite.PlannedPair, user string) HalfResult {
	h := HalfResult{Protocol: "tcp"}
	unknown := func(cause, reason string) HalfResult {
		h.Saw, h.Cause, h.Reason = sawUnknown, cause, reason
		return h
	}
	if !r.nodes[pp.To].SSH {
		return unknown(suite.CauseNoSSHServer, noSSHServer(pp))
	}
	switch a, asked := r.accounts[pp.To][user]; {
	case !asked && r.unsaid[pp.To] != nil:
		return unknown("no-account", fmt.Sprintf("the lab couldn't say whether %s has the account %s, so no login as it was tried: %v", pp.To, user, r.unsaid[pp.To]))
	case !asked:
		return unknown("no-account", fmt.Sprintf("nobody asked the lab for the account %s on %s, so no login as it was tried", user, pp.To))
	case !a.Exists:
		return unknown("no-account", fmt.Sprintf("the lab couldn't make the account %s on %s, so no login as it was tried: %s", user, pp.To, a.Detail))
	}
	h.Probe = agent.ProtoSSH
	res, err := r.tryLogin(ctx, pp.From, pp.To, user)
	if err != nil {
		return unknown("probe-error", err.Error())
	}
	h.Outcome = &res
	switch res.Outcome {
	case agent.Denied:
		if cause, why := r.refusalInDoubt(ctx, pp.From, pp.To, user); why != "" {
			return unknown(cause, "the SSH server refused the login, but "+why+", so the refusal may not be the policy's")
		}
		if checks := pp.Needs.SSHChecks; len(checks) > 0 {
			return unknown(causeRulesDiffer, fmt.Sprintf("the SSH server refused the login, but SSH rule %s in the policy demands a check of %s on %s as %s, as tailsuite reads it, so the lab may not hold what the policy says", checks[0], pp.From, pp.To, user))
		}
		if rules := pp.Needs.SSHRules; len(rules) > 0 {
			return unknown(causeRulesDiffer, fmt.Sprintf("the SSH server refused the login, but SSH rule %s in the policy lets %s in to %s as %s, as tailsuite reads it, so the lab may not hold what the policy says", rules[0], pp.From, pp.To, user))
		}
		// The login is its own positive control: on that connection, the server
		// answered this source and named what it turned down.
		h.Saw, h.Reason, h.StoppedAt = sawBlocked, "the SSH server refused the login", stoppedAtSSH
		h.Control = &Control{From: pp.From, Alive: true}
		return h
	case agent.Check:
		if cause, why, _ := r.serverInDoubt(ctx, pp.To); why != "" {
			return unknown(cause, "the SSH server asked for a check, but "+why+", so the demand may not be the policy's")
		}
		if len(pp.Needs.SSHChecks) == 0 {
			return unknown(causeRulesDiffer, fmt.Sprintf("the SSH server asked for a check, but no ssh rule in the policy demands one of %s on %s as %s, as tailsuite reads them, so the lab may not hold what the policy says", pp.From, pp.To, user))
		}
		// Its own positive control, as a refusal at the SSH rule is.
		h.Saw, h.Reason = sawCheck, "the SSH server asked for a check"
		h.Control = &Control{From: pp.From, Alive: true}
		return h
	case agent.NoAccount:
		return unknown("no-account", fmt.Sprintf("the SSH server found no account %s on %s, though the lab had said that it was there, so nothing shows what the policy does", user, pp.To))
	}
	h.Saw, h.Reason, h.Cause = r.saw(ctx, h.Probe, res, pp.To)
	switch {
	case h.Saw == sawReached && len(pp.Needs.SSHRules) == 0:
		return unknown(causeRulesDiffer, fmt.Sprintf("the SSH server let the login in, but no ssh rule in the policy lets %s in to %s as %s, as tailsuite reads them, so the lab may not hold what the policy says", pp.From, pp.To, user))
	case h.Saw == sawReached && len(pp.Needs.SSHChecks) > 0:
		return unknown(causeRulesDiffer, fmt.Sprintf("the SSH server let the login in without a check, but SSH rule %s in the policy demands one, as tailsuite reads it, so the lab may not hold what the policy says", pp.Needs.SSHChecks[0]))
	case h.Saw == sawBlocked:
		if r.block(ctx, pp, sshPort, &h); h.Saw == sawBlocked {
			h.StoppedAt = stoppedAtNetwork
		}
	}
	return h
}

// refusalInDoubt says why a login that the server refused may not have been
// refused by the policy, or "" when nothing else is left: the target holds the
// address that was tried, and the SSH policy it holds is this run's and has
// nothing that may let the source in as that login. The caller has seen that the
// account exists.
func (r *runner) refusalInDoubt(ctx context.Context, from, to, user string) (cause, why string) {
	cause, why, s := r.serverInDoubt(ctx, to)
	if why == "" && s.Policy.MayAccept([]netip.Addr{r.nodes[from].IPv4, r.nodes[from].IPv6}, user) {
		return "ssh-may-accept", fmt.Sprintf("the SSH policy that %s holds may let %s in as %s", to, from, user)
	}
	return cause, why
}

// serverInDoubt says why an SSH server's answer may not come from the target under
// this run's policy, or "", with what its client says of it: the target holds the
// address that was tried, and the SSH policy it holds is this run's.
func (r *runner) serverInDoubt(ctx context.Context, to string) (cause, why string, s engine.SSHServer) {
	switch holds, err := r.holdsItsAddress(ctx, to); {
	case err != nil:
		return "probe-error", fmt.Sprintf("%s's agent couldn't say whether the address is its own (%v)", to, err), s
	case !holds:
		return "other-peer", to + " doesn't hold the address that was tried", s
	}
	s, err := r.sshServer(ctx, to)
	switch {
	case err != nil:
		return "ssh-unreadable", fmt.Sprintf("the SSH policy that %s holds couldn't be read (%v)", to, err), s
	case !s.Current:
		return "ssh-unreadable", "the SSH policy that " + to + " holds isn't this run's", s
	}
	return "", "", s
}

// sshServer is what a node's own Tailscale client says of its SSH server, asked
// once per run, as its filter is.
func (r *runner) sshServer(ctx context.Context, name string) (engine.SSHServer, error) {
	return readOnce(ctx, r, "ssh server", name, r.servers, r.cfg.Lab.SSHServer)
}

// sshControl shows that a device's SSH server is running, for a source that got no
// answer from it. The proof is another device that the filter lets in, or might,
// and that gets the server's first line. When there are some and none gets it, the
// server may be dead, whatever the client says.
//
// Only when the filter lets in no other device does the target's own client speak
// for the server: it's on, and holds this run's SSH policy. That's weaker, since
// it doesn't show that the server answers anybody. An SSH server can't be its own
// control as a listener is: a node's traffic to its own address never gets to it.
//
// It fills in c, as try does.
func (r *runner) sshControl(ctx context.Context, to string, c *Control, try func(from string) bool) {
	c.From = to
	f, err := r.filter(ctx, to)
	if err != nil {
		return
	}
	others := 0
	for _, from := range r.names() {
		if from == to {
			continue
		}
		if _, admits := labsFault(f, nil, "tcp", sshPort, r.nodes[from].IPv4, r.nodes[to].IPv4); admits == "" {
			continue
		}
		c.From = from
		if others++; try(from) {
			return
		}
	}
	if others > 0 {
		return
	}
	if holds, err := r.holdsItsAddress(ctx, to); err != nil || !holds {
		return // the source tried an address that isn't the server's
	}
	s, err := r.sshServer(ctx, to)
	switch {
	case err != nil:
	case s.On:
		c.SSHServer, c.Alive = "on", s.Current
	default:
		c.SSHServer = "off"
	}
}

func noSSHServer(pp suite.PlannedPair) string {
	if pp.Through != nil {
		return suite.NoServerBehind(pp.To, *pp.Through)
	}
	return pp.To + " runs no Tailscale SSH server in this lab"
}

// judgeLogin turns what came of a login into its pair's result, and the cause.
// Only a refusal that says where it happened is one. A demanded check is neither
// accepted nor refused, so it passes expect: check and nothing else (0075).
func judgeLogin(expect, user string, h HalfResult) (Result, string, string) {
	refused := map[string]string{stoppedAtNetwork: "at the network", stoppedAtSSH: "at the SSH rule"}[h.StoppedAt]
	switch {
	case expect == suite.Allow && h.Saw == sawReached, expect == suite.Deny && h.Saw == sawBlocked && refused != "", expect == suite.Check && h.Saw == sawCheck:
		return Pass, "", "halves"
	case expect == suite.Allow && h.Saw == sawCheck:
		return Fail, "expected allow, and the server asked for a check before the login as " + user, "halves"
	case expect == suite.Deny && h.Saw == sawCheck:
		return Fail, "expected deny, and the server asked for a check instead of refusing the login as " + user, "halves"
	case expect == suite.Check && h.Saw == sawReached:
		return Fail, "expected a check, and the login as " + user + " got in without one", "halves"
	case expect == suite.Check && h.Saw == sawBlocked && refused != "":
		return Fail, "expected a check, and the login as " + user + " was refused " + refused, "halves"
	case expect == suite.Deny && h.Saw == sawReached:
		return Fail, "expected deny, and the login as " + user + " got in", "halves"
	case expect == suite.Allow && h.Saw == sawBlocked && refused != "":
		return Fail, "expected allow, and the login as " + user + " was refused " + refused, "halves"
	}
	return Unknown, h.Reason, "halves"
}

// refusedWhere says where the policy refused a passing test's logins, for a person,
// or "" when it has none.
func (t TestResult) refusedWhere() string {
	if t.SSH == "" || t.Result != Pass || t.Expect != suite.Deny {
		return ""
	}
	network, rule := 0, 0
	for _, p := range t.Pairs {
		switch p.stoppedAt() {
		case stoppedAtNetwork:
			network++
		case stoppedAtSSH:
			rule++
		}
	}
	switch {
	case network+rule == 0:
		return ""
	case rule == 0:
		return "refused at the network"
	case network == 0:
		return "refused at the SSH rule"
	}
	return fmt.Sprintf("%d refused at the network, %d at the SSH rule", network, rule)
}

// stoppedAt is where a pair's login was refused, or "".
func (p PairResult) stoppedAt() string {
	for _, h := range p.Halves {
		if h.StoppedAt != "" {
			return h.StoppedAt
		}
	}
	return ""
}

// loginsNotCompared is what a diff says when either version has an SSH server:
// a change that lets somebody in as root would otherwise read as none.
const loginsNotCompared = "SSH logins aren't compared yet (#173): only who reaches port 22 of a device is."

// hasSSHServer says whether lab.yaml gives any device Tailscale's SSH server.
func hasSSHServer(lab project.Lab) bool {
	for _, d := range lab.Devices {
		if d.SSH {
			return true
		}
	}
	return false
}
