//go:build integration || tailscale

package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// SSH logins under the Tailscale engine's own copy of a policy, with its own
// markers. The same steps run twice: on headscale, on every pull request
// (TestTailscaleCopyOnHeadscale), and on a real tailnet, in a run that takes
// an approval (TestSSHLogins). So a mistake in the steps, or in what the
// copy means once users are tags, shows without credentials.

// sshLab is a running lab that takes a policy as it's given.
type sshLab interface {
	engine.Lab
	Netmap(ctx context.Context, n engine.Node) (engine.Netmap, error)
	WaitReady(ctx context.Context, port uint16) error
	StillHolds(ctx context.Context) error
	// set sets the policy, which has the markers of port, and waits for nothing.
	set(ctx context.Context, marked []byte, port uint16) error
}

// sshSteps are the steps, on a lab that runs sshlogins.Plan under sshlogins.Policy.
type sshSteps struct {
	lab sshLab
	sb  sandbox.Sandbox
}

func (s *sshSteps) run(ctx context.Context, t *testing.T) {
	step := func(name string, do func(t *testing.T)) {
		began := time.Now()
		t.Run(name, do)
		t.Logf("%s took %s", name, time.Since(began).Round(100*time.Millisecond))
	}
	step("TestWhatEachNodeHolds", func(t *testing.T) { s.whatEachNodeHolds(ctx, t) })
	c := sshlogins.New(ctx, t, s.sb, s.lab)
	step("TestEveryServerAnswers", func(t *testing.T) { s.everyServerAnswers(ctx, t, c) })
	step("TestTheTable", func(t *testing.T) {
		c.Servers(ctx, t)
		// No copy here has a check: every device is tagged.
		c.Rows(ctx, t, slices.DeleteFunc(sshlogins.Rows(), func(r sshlogins.Row) bool { return r.Check }))
	})
	step("TestAnSSHRuleAloneOpensNothing", func(t *testing.T) { s.anSSHRuleAloneOpensNothing(ctx, t, c) })
	step("TestNoLoginBeforeTheSSHPolicy", func(t *testing.T) {
		c.Changes(ctx, t, s.apply)
		c.Servers(ctx, t)
	})
	p := loginsProject(t)
	low, err := Lower(p.Tailnet)
	if err := errors.Join(err, low.Err()); err != nil {
		t.Fatal(err)
	}
	step("TestTheMarkersArrive", func(t *testing.T) { s.theMarkersArrive(ctx, t, low.Policy) })
	step("TestTheSuite", func(t *testing.T) { runSuite(ctx, t, s.sb, s.lab, p, low, suiteResults, true) })
}

// apply sets the engine's copy of a policy with new markers, as Start does, and
// waits for it.
func (s *sshSteps) apply(ctx context.Context, src string) error {
	low, err := sshCopy(src)
	if err != nil {
		return err
	}
	port, err := s.set(ctx, low.Policy)
	if err != nil {
		return err
	}
	return s.lab.WaitReady(ctx, port)
}

func (s *sshSteps) set(ctx context.Context, lowered []byte) (port uint16, err error) {
	var current []engine.Netmap
	for _, n := range s.lab.Nodes() {
		nm, err := s.lab.Netmap(ctx, n)
		if err != nil {
			return 0, err
		}
		current = append(current, nm)
	}
	port, err = engine.NewMarkerPort(current)
	if err != nil {
		return 0, err
	}
	marked, err := withMarkers(lowered, port, sshlogins.Plan().Devices, 0, nil)
	if err != nil {
		return 0, err
	}
	return port, s.lab.set(ctx, marked, port)
}

func (s *sshSteps) node(t *testing.T, name string) engine.Node {
	t.Helper()
	nodes := s.lab.Nodes()
	i := slices.IndexFunc(nodes, func(n engine.Node) bool { return n.Name == name })
	if i < 0 {
		t.Fatalf("no node %s", name)
	}
	return nodes[i]
}

// said is an error for the log, with each device's name for its addresses.
func (s *sshSteps) said(err error) string { return sshlogins.Clean(said(err), s.lab.Nodes()) }

// whatEachNodeHolds logs what nodesHold finds. It fails only for what can't be read.
func (s *sshSteps) whatEachNodeHolds(ctx context.Context, t *testing.T) {
	held, problems := nodesHold(ctx, s.sb, s.lab)
	for _, line := range held {
		t.Log(line)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
}

// everyServerAnswers waits for the first line of each server, from every device that
// reaches it: a tunnel's first packets can take longer than a login's own limit.
func (s *sshSteps) everyServerAnswers(ctx context.Context, t *testing.T, c *sshlogins.Checker) {
	var wg sync.WaitGroup
	seen := map[[2]string]bool{}
	for _, r := range sshlogins.Rows() {
		if pair := [2]string{r.From, r.To}; !r.Open || seen[pair] {
			continue
		} else {
			seen[pair] = true
		}
		wg.Go(func() {
			began, tries := time.Now(), 0
			_, err := waitFor(ctx, answered, 45*time.Second, func(ctx context.Context) (agent.ProbeResult, error) {
				tries++
				return c.FirstLine(ctx, r.From, r.To)
			})
			if err != nil {
				t.Errorf("%s never reached %s's SSH server", r.From, r.To)
			}
			t.Logf("%s to %s: %d tries, %s", r.From, r.To, tries, time.Since(began).Round(time.Millisecond))
		})
	}
	wg.Wait()
}

// An ssh rule lets phone in to db, and no network rule names the two together (0065).
func (s *sshSteps) anSSHRuleAloneOpensNothing(ctx context.Context, t *testing.T, c *sshlogins.Checker) {
	phone, db := s.node(t, "phone"), s.node(t, "db")
	server, err := s.lab.SSHServer(ctx, db)
	if err != nil {
		t.Fatalf("db: %s", s.said(err))
	}
	if !server.Policy.MayAccept([]netip.Addr{phone.IPv4, phone.IPv6}, "root") {
		t.Errorf("db's SSH policy doesn't let phone in, so this shows nothing: %s", sshlogins.Describe(server, s.lab.Nodes()))
	}
	for _, way := range [][2]engine.Node{{phone, db}, {db, phone}} {
		from, to := way[0], way[1]
		nm, err := s.lab.Netmap(ctx, to)
		if err != nil {
			t.Fatalf("%s: %s", to.Name, s.said(err))
		}
		if slices.ContainsFunc(nm.Filter.Rules, func(r engine.FilterRule) bool { return r.SrcAdmits(from.IPv4) || r.SrcAdmits(from.IPv6) }) {
			t.Errorf("%s's filter has a rule for %s", to.Name, from.Name)
		}
		peers := slices.ContainsFunc(nm.Peers, func(p engine.Peer) bool { return slices.Contains(p.Addrs, from.IPv4) })
		t.Logf("%s has %s as a peer: %t", to.Name, from.Name, peers)
	}
	if r, err := c.FirstLine(ctx, "phone", "db"); err != nil {
		t.Errorf("phone's try to reach db's SSH server: %s", s.said(err))
	} else if !blocked(r) {
		t.Errorf("phone reached db's SSH server: %s", r.Outcome)
	}
}

// theMarkersArrive changes the policy to the suite's, and logs when each server shows
// the filter's marker and when the SSH policy's.
func (s *sshSteps) theMarkersArrive(ctx context.Context, t *testing.T, lowered []byte) {
	port, err := s.set(ctx, lowered)
	if err != nil {
		t.Fatal(s.said(err))
	}
	began := time.Now()
	var wg sync.WaitGroup
	for _, n := range s.lab.Nodes() {
		if !n.SSH {
			continue
		}
		wg.Go(func() {
			var filter, ssh time.Duration
			last, err := waitFor(ctx, bothMarkers, DefaultWait.Bound, func(ctx context.Context) (shown, error) {
				nm, err := s.lab.Netmap(ctx, n)
				now, at := markersIn(nm, port), time.Since(began)
				if now.filter && filter == 0 {
					filter = at
				}
				if now.ssh && ssh == 0 {
					ssh = at
				}
				return now, err
			})
			if err != nil {
				t.Errorf("%s doesn't show both markers: %+v", n.Name, last)
			}
			t.Logf("%s shows the filter's marker after %s, and the SSH policy's after %s", n.Name, filter.Round(time.Millisecond), ssh.Round(time.Millisecond))
		})
	}
	wg.Wait()
	if err := s.lab.WaitReady(ctx, port); err != nil {
		t.Error(s.said(err))
	}
}

// runSuite runs a project's own tests, under its policy, as `tailsuite test` does, and
// wants these results. The engine's table may still refuse routes (#234): these tests
// are what it goes by. With everyLogin it tries the table of SSH logins too, and wants
// the one that sshlogins has (#271).
func runSuite(ctx context.Context, t *testing.T, sb sandbox.Sandbox, lab interface {
	engine.Lab
	StillHolds(ctx context.Context) error
}, p *project.Project, low engine.Lowering, results map[string]string, everyLogin bool) {
	t.Helper()
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	caps := slices.Clone(New(Config{}).Capabilities())
	caps[slices.IndexFunc(caps, func(c engine.Entry) bool { return c.Capability == engine.SubnetRoutes })].Support = engine.Native
	planned, err := suite.Build(p, append(tests, suite.PolicyTests(p.Tailnet.Policy)...), caps, low)
	if err != nil {
		t.Fatal(err)
	}
	options, err := suite.Resolve(p.Lab, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var matrix *suite.Matrix
	var logins *suite.Logins
	if everyLogin {
		matrix = suite.BuildMatrix(p, caps, low, options)
		logins = suite.BuildLogins(p, caps, low, options, suite.Accounts(p.Tailnet.Policy, planned))
	}
	clean := func(text string) string { return sshlogins.Clean(text, lab.Nodes()) }
	run, err := runner.Execute(ctx, runner.Config{
		Sandbox: sb, Lab: lab, Engine: Name, Version: VersionString, Project: p, Options: options, Holds: lab.StillHolds,
		Matrix: matrix, Logins: logins,
	}, planned)
	if err != nil {
		t.Fatal(clean(said(err)))
	}
	for _, problem := range suiteProblems(run, results, clean) {
		t.Error(problem)
	}
	if everyLogin {
		table := map[string]string{}
		for _, l := range run.Logins.Cells {
			at := l.From + ">" + l.To + " " + l.Login
			if table[at] = strings.TrimSpace(string(l.State) + " " + l.StoppedAt); l.State == runner.LoginUnknown {
				t.Log(clean(at + ": " + l.Cause + ": " + l.Reason))
			}
		}
		for _, problem := range sshlogins.TableProblems(table) {
			t.Error(problem)
		}
		t.Log(run.Headline.Logins)
	}
	for _, r := range run.Tests {
		how := ""
		for _, pair := range r.Pairs {
			for _, h := range pair.Halves {
				if h.Saw == "blocked" && h.Outcome != nil {
					how += fmt.Sprintf(" (%s to %s ended in %s, with no route: %t)", pair.From, pair.To, h.Outcome.Outcome, h.Outcome.NoRoute)
				}
			}
		}
		t.Log(clean(r.Name + ": " + became(r) + how))
	}
}

func buildAgent(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "tailsuite-agent")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "github.com/bulkhead-labs/tailsuite/cmd/tailsuite-agent") //nolint:gosec,noctx // G204: this test's own temporary file; no deadline to honour
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, b)
	}
	agentBinary, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return agentBinary
}

// testLimit is how long a test may take, whatever ran before it. It leaves go test
// enough of its own timeout for the test to report and remove its lab, and for those
// that come after it.
func testLimit(t *testing.T, most, after time.Duration) time.Duration {
	t.Helper()
	d, ok := t.Deadline()
	if !ok {
		return most
	}
	left := limitWithin(time.Until(d), most, after)
	if left <= 0 {
		t.Fatal("no time left before go test's own timeout")
	}
	return left
}
