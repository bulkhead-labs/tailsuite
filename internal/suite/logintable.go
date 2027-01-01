package suite

import (
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// OrdinaryAccount is the account that stands for every one that nobody named. An
// ssh rule for autogroup:nonroot lets those in too, and only a login as one of
// them shows it (0074).
const OrdinaryAccount = "tailsuite-user"

// Logins is what a run tries after its other checks: every device, on every SSH server,
// as each account (0074).
type Logins struct {
	// Accounts are the ones tried: root, Ordinary, and then the named ones by name.
	Accounts []string
	// Ordinary is OrdinaryAccount, or "" when a rule or a test names that one too:
	// then it's an account like any other.
	Ordinary string
	// Cells are sorted by server, account and source. Each account has one for each
	// server and each other device.
	Cells []Login
	// Skipped and SkippedBy are as on a Matrix.
	Skipped   string
	SkippedBy *Skip
	// NoServer says the policy has ssh rules, and no device in lab.yaml has
	// ssh: true to try them on.
	NoServer bool
}

// Login is one device's login on another's SSH server. Its Probe is ssh.
type Login struct {
	PlannedPair
	As string
}

// BuildLogins plans the logins as root, as OrdinaryAccount and as each of the names,
// which are Accounts'. It's nil when there's nothing to say of logins: no SSH server
// and no ssh rule, or no second device to log in from. A run narrowed to some tests
// leaves them out, as it does the matrix.
func BuildLogins(p *project.Project, caps engine.Capabilities, low engine.Lowering, o Options, names []string) *Logins {
	var devices, servers []string
	for name, d := range p.Lab.Devices {
		devices = append(devices, name)
		if d.SSH {
			servers = append(servers, name)
		}
	}
	slices.Sort(devices)
	slices.Sort(servers)
	switch {
	case len(servers) == 0 && (p.Tailnet.Policy == nil || len(p.Tailnet.Policy.Policy.SSH) == 0):
		return nil
	case len(servers) == 0:
		return &Logins{NoServer: true}
	case len(devices) < 2:
		return nil
	}
	if skipped, by := narrowed(o); by != nil {
		return &Logins{Skipped: skipped, SkippedBy: by}
	}

	l := &Logins{Accounts: []string{"root"}}
	if !slices.Contains(names, OrdinaryAccount) {
		l.Ordinary = OrdinaryAccount
		l.Accounts = append(l.Accounts, OrdinaryAccount)
	}
	named := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == "root" })
	slices.Sort(named)
	l.Accounts = append(l.Accounts, slices.Compact(named)...)

	pl := NewPlanner(p.Tailnet, caps, low)
	for _, to := range servers {
		for _, as := range l.Accounts {
			for _, from := range devices {
				if from == to {
					continue // a server never answers its own device
				}
				pair := Pair{From: from, To: to}
				needs := pl.sayOnce(pl.Needs(Test{SSH: as, Port: 22, Protocols: []string{"tcp"}}, pair))
				l.Cells = append(l.Cells, Login{PlannedPair: PlannedPair{Pair: pair, Probe: "ssh", Needs: needs}, As: as})
			}
		}
	}
	return l
}
