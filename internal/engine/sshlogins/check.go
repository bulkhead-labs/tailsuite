package sshlogins

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

const probeTimeout = 3 * time.Second

// Checker tries logins in a lab of either engine that runs Plan.
type Checker struct {
	lab      engine.Lab
	nodes    map[string]engine.Node
	sessions map[string]*control.Session
}

// New opens a session with every node of a lab that's ready, and makes the
// accounts that the rows log in as.
func New(ctx context.Context, t *testing.T, sb sandbox.Sandbox, lab engine.Lab) *Checker {
	t.Helper()
	c := &Checker{lab: lab, nodes: map[string]engine.Node{}, sessions: map[string]*control.Session{}}
	accounts := map[string][]string{}
	for _, r := range Rows() {
		if !slices.Contains(accounts[r.To], r.As) {
			accounts[r.To] = append(accounts[r.To], r.As)
		}
	}
	for _, n := range lab.Nodes() {
		s, err := control.Start(ctx, sb, n.Sandbox)
		if err != nil {
			t.Fatalf("a session with %s: %s", n.Name, c.clean(err.Error()))
		}
		t.Cleanup(func() { _ = s.Close() })
		c.nodes[n.Name], c.sessions[n.Name] = n, s
		if len(accounts[n.Name]) == 0 {
			continue
		}
		made, err := s.MakeAccounts(ctx, accounts[n.Name])
		if err != nil {
			t.Fatalf("%s's accounts: %s", n.Name, c.clean(err.Error()))
		}
		for _, a := range made {
			if !a.Exists {
				t.Fatalf("%s has no account %s: %s", n.Name, a.Name, c.clean(a.Detail))
			}
		}
	}
	return c
}

// probe tries one login or, as nobody, reads only the server's first line. That
// takes no login, so it shows what the network lets through.
func (c *Checker) probe(ctx context.Context, from, to, as string) (agent.ProbeResult, error) {
	return c.sessions[from].Probe(ctx, agent.ProbeSpec{
		Proto: agent.ProtoSSH, Host: c.nodes[to].IPv4.String(), Port: 22, User: as,
		Via: engine.TailnetInterface, Timeout: agent.Duration(probeTimeout),
	})
}

// FirstLine reads only the server's first line, which shows that the port is open.
func (c *Checker) FirstLine(ctx context.Context, from, to string) (agent.ProbeResult, error) {
	return c.probe(ctx, from, to, "")
}

func (c *Checker) login(ctx context.Context, t *testing.T, from, to, as string) agent.ProbeResult {
	t.Helper()
	if as == "" {
		t.Fatalf("%s to %s: a login needs a name", from, to)
	}
	r, err := c.probe(ctx, from, to, as)
	if err != nil {
		t.Errorf("%s to %s as %s: %s", from, to, as, c.clean(err.Error()))
	}
	return r
}

// blocked says whether a probe never reached its target: dropped, or with no
// route, since the two aren't peers.
func blocked(r agent.ProbeResult) bool {
	return r.Outcome == agent.Timeout && !r.Connected || r.Outcome == agent.Error && r.NoRoute
}

// Servers checks what each node's own client says: the server is on where the
// plan has one, and nowhere else, and holds the policy of the last apply.
func (c *Checker) Servers(ctx context.Context, t *testing.T) {
	t.Helper()
	for _, d := range Plan().Devices {
		s, err := c.lab.SSHServer(ctx, c.nodes[d.Name])
		if err != nil {
			t.Errorf("%s: %s", d.Name, c.clean(err.Error()))
			continue
		}
		if s.On != d.SSH || d.SSH && !s.Current {
			t.Errorf("%s runs an SSH server: %t, with the last apply's policy: %t; want one: %t", d.Name, s.On, s.Current, d.SSH)
		}
	}
}

// Rows tries every row, each with the traffic and with what the target itself
// holds: its packet filter and its SSH policy. One that fails is tried again, to
// tell a bad moment from a rule, and still fails.
func (c *Checker) Rows(ctx context.Context, t *testing.T, rows []Row) {
	t.Helper()
	for _, r := range rows {
		t.Run(r.Name(), func(t *testing.T) {
			problems := c.row(ctx, t, r)
			for _, p := range problems {
				t.Error(c.clean(p))
			}
			if len(problems) > 0 {
				s, err := c.lab.SSHServer(ctx, c.nodes[r.To])
				t.Logf("%s's SSH server: %s (%s)", r.To, Describe(s, c.lab.Nodes()), c.clean(fmt.Sprint(err)))
				t.Logf("tried again: %s", c.clean(fmt.Sprintf("%q", c.row(ctx, t, r))))
			}
		})
	}
}

func (c *Checker) clean(text string) string { return Clean(text, c.lab.Nodes()) }

// said is a probe's result on one line.
func (c *Checker) said(r agent.ProbeResult) string {
	out := string(r.Outcome)
	if r.Detail != "" {
		out += " (" + c.clean(r.Detail) + ")"
	}
	if r.Connected {
		out += ", connected"
	}
	if r.NoRoute {
		out += ", no route"
	}
	return out + ", in " + time.Duration(r.Total).Round(time.Millisecond).String()
}

func (c *Checker) row(ctx context.Context, t *testing.T, r Row) (problems []string) {
	t.Helper()
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	// Both at once: where the port is closed, each takes all its time.
	var first agent.ProbeResult
	var err error
	var wg sync.WaitGroup
	wg.Go(func() { first, err = c.probe(ctx, r.From, r.To, "") })
	got := c.login(ctx, t, r.From, r.To, r.As)
	wg.Wait()
	t.Logf("the first line: %s; the login: %s", c.said(first), c.said(got))
	switch {
	case err != nil:
		problem("the first line: %v", err)
	case r.Open && first.Outcome != agent.Success, !r.Open && !blocked(first):
		problem("port 22 is open: %t, and the first line gave %s", r.Open, c.said(first))
	}

	ok := false
	switch {
	case !r.Open:
		ok = blocked(got)
	case r.Check:
		ok = got.Outcome == agent.Check
	case r.Named:
		ok = got.Outcome == agent.Success
	default:
		ok = got.Outcome == agent.Denied && strings.Contains(got.Detail, r.Says)
	}
	if !ok {
		problem("the login gave %s", c.said(got))
	}

	// A refusal is the policy's only when the target's own rules say so too.
	from := c.nodes[r.From]
	f, err := c.lab.CompiledFilter(ctx, c.nodes[r.To])
	if err != nil {
		problem("%v", err)
	} else if admits := slices.ContainsFunc(f.Rules, func(fr engine.FilterRule) bool {
		return fr.HasPort(22) && fr.SrcAdmits(from.IPv4)
	}); admits != r.Open {
		problem("%s's filter may admit %s on TCP 22: %t, want %t", r.To, r.From, admits, r.Open)
	}
	s, err := c.lab.SSHServer(ctx, c.nodes[r.To])
	if err != nil {
		problem("%v", err)
	} else if may := s.Policy.MayAccept([]netip.Addr{from.IPv4, from.IPv6}, r.As); may != r.Named {
		problem("%s's SSH policy may let %s in as %s: %t, want %t", r.To, r.From, r.As, may, r.Named)
	}
	return problems
}

// swap is Policy with one ssh rule: who may log in to server as root.
func swap(who string) string {
	at := strings.Index(Policy, `"ssh": [`)
	if who == "" {
		return Policy[:at] + "}"
	}
	return Policy[:at] + `"ssh": [{"action": "accept", "src": ["` + who + `"], "dst": ["tag:prod"], "users": ["root"]}],` + "\n}"
}

// Policies are all that the lab runs under, each as a user would write it.
func Policies() []string { return []string{Policy, swap(alice), swap(bob), swap("")} }

const alice, bob = "alice@example.com", "bob@example.com"

// swaps is how often who may log in changes, before nobody may.
const swaps = 4

// Changes has two devices take turns at being let in as root, and tries both
// logins as soon as apply returns, which is when a run would. Each must get the
// new policy's answer. The last change takes the ssh section away, and the old
// rule must go with it.
func (c *Checker) Changes(ctx context.Context, t *testing.T, apply func(ctx context.Context, policy string) error) {
	t.Helper()
	owners := map[string]string{"laptop": alice, "phone": bob}
	turns := []string{"phone", "laptop"}
	old := 0
	for i := range swaps + 1 {
		in := ""
		if i < swaps {
			in = turns[i%len(turns)]
		}
		began := time.Now()
		if err := apply(ctx, swap(owners[in])); err != nil {
			t.Fatalf("change %d: %s", i+1, c.clean(err.Error()))
		}
		t.Logf("change %d took %s to apply", i+1, time.Since(began).Round(time.Millisecond))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, from := range turns {
			wg.Go(func() {
				r := c.login(ctx, t, from, "server", "root")
				want := agent.Denied
				if from == in {
					want = agent.Success
				}
				if r.Outcome != want {
					mu.Lock()
					defer mu.Unlock()
					old++
					t.Errorf("change %d: %s logs in as root: %s, want %s", i+1, from, c.said(r), want)
				}
			})
		}
		wg.Wait()
	}
	t.Logf("%d of %d logins didn't get the new policy's answer", old, (swaps+1)*len(turns))
}
