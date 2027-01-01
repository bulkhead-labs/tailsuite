//go:build integration

package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// SSH logins on a real headscale lab, with Tailscale's own SSH server (#221). The
// project is testdata/logins. Its tests, by the names they're asked for here:
const (
	rootIn       = "laptop logs in as root"
	adminIn      = "laptop logs in as admin"
	deployIn     = "phone logs in as deploy"
	phoneReaches = "phone reaches the server"
	phoneOut     = "phone can't log in as root"
	kioskOut     = "kiosk can't log in as root"
	serverToDB   = "the server logs in to the database"
	laptopNotDB  = "laptop can't log in to the database"
	phoneNotDB   = "phone can't log in to the database"
	phoneNotPort = "phone can't reach the database's SSH server"
	deskIn       = "laptop logs in to its owner's desk"
	vaultOut     = "nobody logs in to the vault"
	opsHeldUp    = "alice is held up as ops"
	policyIn     = "policy sshTests[0]: bob@example.com → tag:prod as deploy"
	policyOut    = "policy sshTests[0]: bob@example.com → tag:prod as root"
)

// The steps share one lab, and run in order: each puts back what it broke, but for
// the last.
func TestLogins(t *testing.T) {
	login := func(name, from, to, as, expect string) suite.Test {
		return suite.Test{Name: name, From: from, To: to, Port: 22, SSH: as, Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{"tcp"}}
	}
	f := startLabFor(t, behindTheServer(t),
		login(wrongIn, "phone", "server", "root", suite.Allow),
		login(wrongOut, "laptop", "server", "root", suite.Deny),
		login(wrongVault, "laptop", "vault", "root", suite.Allow),
		login(printerOut, "laptop", "10.20.0.0/24", "root", suite.Deny),
		login(wrongOpsIn, "laptop", "server", "ops", suite.Allow),
		login(wrongOpsOut, "laptop", "server", "ops", suite.Deny),
		login(wrongRootCheck, "laptop", "server", "root", suite.Check),
		login(wrongAdminCheck, "laptop", "server", "admin", suite.Check),
		login(wrongPhoneCheck, "phone", "server", "root", suite.Check),
		login(wrongDBCheck, "laptop", "db", "ops", suite.Check))
	t.Run("TestTheSSHSuite", f.theSSHSuite)
	t.Run("TestTheLoginTable", f.theLoginTable)
	t.Run("TestOneServerTakesManyLoginsAtOnce", f.oneServerTakesManyLoginsAtOnce)
	t.Run("TestAcceptedLoginOpensAShell", f.acceptedLoginOpensAShell)
	t.Run("TestAMissingAccountIsNeverADeny", f.aMissingAccountIsNeverADeny)
	t.Run("TestALocalpartRuleReachesItsSourcesOwnDevices", f.aLocalpartRuleReachesItsSourcesOwnDevices)
	t.Run("TestAReplacedSSHPolicyProvesNothing", f.aReplacedSSHPolicyProvesNothing)
	t.Run("TestEachCheckCanFail", f.eachCheckCanFail)
	t.Run("TestChecksDontPileUp", f.checksDontPileUp)
	t.Run("TestACheckNeedsTheControlPlane", f.aCheckNeedsTheControlPlane)
	t.Run("TestAPausedNodeIsNeverADeny", f.aPausedNodeIsNeverADeny)
	t.Run("TestAStoppedServerIsNeverADeny", f.aStoppedServerIsNeverADeny)
}

// behindTheServer is testdata/logins with a LAN behind server, so the lab's SSH
// server is a subnet router too, and every result there is one of both (0066).
func behindTheServer(t *testing.T) *project.Project {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../suite/testdata/logins")); err != nil {
		t.Fatal(err)
	}
	for file, change := range map[string][2]string{
		project.LabFile:    {"  server: { os: linux, ssh: true }\n", "  server: { os: linux, ssh: true, routes: [10.20.0.0/24] }\n"},
		project.TFVarsFile: {`{ tags = ["tag:prod"] }`, `{ tags = ["tag:prod"], routes = ["10.20.0.0/24"] }`},
	} {
		path := filepath.Join(dir, file)
		b, err := os.ReadFile(path)
		if err != nil || strings.Count(string(b), change[0]) != 1 {
			t.Fatalf("%s has no %q to change (%v)", file, change[0], err)
		}
		text := strings.Replace(string(b), change[0], change[1], 1)
		if file == project.LabFile {
			text += "lans:\n  office: { range: 10.20.0.0/24, router: server, hosts: { printer: { ip: 10.20.0.15, listen: [{ tcp: 22 }] } } }\n"
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := p.Tailnet.Device("server"); !d.SSH || len(d.Routes.On()) != 1 || len(p.Tailnet.LANs) != 1 {
		t.Fatalf("server is %+v, with the LANs %+v", d, p.Tailnet.LANs)
	}
	return p
}

// printerOut would be a proven deny, had the lab taken the machine for a device with
// no SSH server.
const printerOut = "nobody logs in to the office behind the server"

// Tests that are wrong about the policy, which must fail.
const (
	wrongIn    = "phone logs in as root (wrongly expected)"
	wrongOut   = "laptop can't log in as root (wrongly expected)"
	wrongVault = "laptop logs in to the vault (wrongly expected)"

	wrongOpsIn      = "laptop logs in as ops (wrongly expected)"
	wrongOpsOut     = "laptop can't log in as ops (wrongly expected)"
	wrongRootCheck  = "laptop is held up as root (wrongly expected)"
	wrongAdminCheck = "laptop is held up as admin (wrongly expected)"
	wrongPhoneCheck = "phone is held up as root (wrongly expected)"
	wrongDBCheck    = "laptop is held up at the database (wrongly expected)"
)

// became is a one-pair test's result on one line, with what it rests on: where the
// login was refused and who the control was, or why it isn't proven.
func became(t *testing.T, run *Run, name string) string {
	t.Helper()
	tr := test(t, run, name)
	if len(tr.Pairs) != 1 {
		t.Fatalf("%s has %d pairs", name, len(tr.Pairs))
	}
	p := tr.Pairs[0]
	out := string(p.Result)
	if len(p.Halves) == 0 || p.Cause != "" && p.Cause != "halves" {
		return out + " " + p.Cause
	}
	h := p.Halves[0]
	for _, s := range []string{h.StoppedAt, h.Cause} {
		if s != "" {
			out += " " + s
		}
	}
	if h.Control != nil && h.Saw == sawBlocked {
		out += " by " + h.Control.From
		if h.Control.SSHServer != "" {
			out += "'s client: " + h.Control.SSHServer
		}
	}
	return out
}

func expectAll(t *testing.T, run *Run, want map[string]string) {
	t.Helper()
	for name, w := range want {
		if got := became(t, run, name); got != w {
			tr := test(t, run, name)
			t.Errorf("%s: %s, want %s (%s) %+v", name, got, w, tr.Reason, tr.Pairs[0].Halves)
		}
	}
}

// only are the fixture's tests with these names.
func (f *fixture) only(names ...string) []suite.Planned {
	return slices.DeleteFunc(f.planned(), func(p suite.Planned) bool { return !slices.Contains(names, p.Name) })
}

// Reaching port 22 and being let in are two results. Each refusal says which half
// of the policy it's from, and has its own control.
func (f *fixture) theSSHSuite(t *testing.T) {
	cfg := f.config()
	planned := f.planned()
	cfg.Matrix, cfg.Baseline = f.matrix(), f.pack(t, planned)
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	run := f.run(t, cfg, planned)
	expectAll(t, run, map[string]string{
		rootIn:       "PASS",
		adminIn:      "PASS",
		deployIn:     "PASS",
		phoneReaches: "PASS",
		phoneOut:     "PASS ssh by phone",
		kioskOut:     "PASS ssh by kiosk",
		serverToDB:   "PASS",
		laptopNotDB:  "PASS network by server",
		phoneNotDB:   "PASS network by server",
		phoneNotPort: "PASS by server",
		deskIn:       "PASS",
		vaultOut:     "PASS network by vault's client: on",
		opsHeldUp:    "PASS",
		printerOut:   "UNKNOWN no-ssh-server",
		policyIn:     "PASS",
		policyOut:    "PASS ssh by phone",
		wrongIn:      "FAIL ssh by phone",
		wrongOut:     "FAIL",
		wrongVault:   "FAIL network by vault's client: on",
		// The same device gets in to the same server as root and as admin, and is asked
		// for a check only as ops.
		wrongOpsIn:      "FAIL",
		wrongOpsOut:     "FAIL",
		wrongRootCheck:  "FAIL",
		wrongAdminCheck: "FAIL",
		wrongPhoneCheck: "FAIL ssh by phone",
		wrongDBCheck:    "FAIL network by server",
	})
	for name, want := range map[string]string{
		wrongIn:         "phone → server: expected allow, and the login as root was refused at the SSH rule",
		wrongOpsIn:      "laptop → server: expected allow, and the server asked for a check before the login as ops",
		wrongOpsOut:     "laptop → server: expected deny, and the server asked for a check instead of refusing the login as ops",
		wrongRootCheck:  "laptop → server: expected a check, and the login as root got in without one",
		wrongPhoneCheck: "phone → server: expected a check, and the login as root was refused at the SSH rule",
		wrongDBCheck:    "laptop → db: expected a check, and the login as ops was refused at the network",
	} {
		if r := test(t, run, name).Reason; r != want {
			t.Errorf("%s: %q, want %q", name, r, want)
		}
	}
	for _, name := range []string{opsHeldUp, wrongOpsIn, wrongOpsOut} {
		h := test(t, run, name).Pairs[0].Halves[0]
		if h.Saw != sawCheck || h.Outcome == nil || h.Outcome.Outcome != agent.Check || h.Control == nil || !h.Control.Alive {
			t.Errorf("%s: %+v", name, h)
		}
		// The link that completes it is kept nowhere.
		if b, err := json.Marshal(h); err != nil || strings.Contains(string(b), "://") {
			t.Errorf("%s: %s %v", name, b, err)
		}
	}
	if len(run.Warnings) != 0 || run.Exit != 1 {
		t.Errorf("exit %d, warnings %q", run.Exit, run.Warnings)
	}

	// Who reaches each server, in the matrix, whoever may log in.
	open := []string{"desk>server:22", "kiosk>server:22", "laptop>server:22", "phone>server:22", "server>db:22", "laptop>desk:22", "laptop>db:5432", "desk>db:5432"}
	for _, c := range run.Matrix.Cells {
		at, want := fmt.Sprintf("%s>%s:%d", c.From, c.To, c.Port), CellClosed
		if slices.Contains(open, at) {
			want = CellOpen
		}
		if c.State != want || (c.Probe == "ssh") != (c.Port == 22) {
			t.Errorf("%s is %s (%s), probed as %s; want %s", at, c.State, c.Reason, c.Probe, want)
		}
		// Only the vault's client speaks for its server: nobody may reach it.
		if c.State == CellClosed && (c.Control.SSHServer == "on") != (c.To == "vault") {
			t.Errorf("%s: the control is %+v", at, c.Control)
		}
	}
	// The baseline reaches the same servers, and puts no listener of its own there.
	n := 0
	for _, check := range run.Baseline.Checks {
		for _, p := range check.Paths {
			at := fmt.Sprintf("%s>%s:%d", p.From, p.To, p.Port)
			if p.Port != 22 || p.Probe != "ssh" {
				continue
			}
			n++
			want := CellClosed
			if slices.Contains(open, at) {
				want = CellOpen
			}
			if p.StandIn || p.State != want {
				t.Errorf("the baseline's %s is %s (%s), stand-in %v; want %s", at, p.State, p.Reason, p.StandIn, want)
			}
		}
	}
	if n == 0 {
		t.Error("the baseline has no path to an SSH server")
	}
	if t.Failed() {
		for _, name := range []string{"desk", "server", "db", "vault"} {
			s, err := f.lab.SSHServer(context.Background(), node(t, f, name))
			t.Logf("%s's SSH server: %+v %v", name, s, err)
		}
	}
}

// logins plans the lab's table, with more accounts than its rules and tests name.
func (f *fixture) logins(t *testing.T, more ...string) *suite.Logins {
	t.Helper()
	low, err := headscale.Lower(f.project.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	names := append(suite.Accounts(f.project.Tailnet.Policy, f.planned()), more...)
	return suite.BuildLogins(f.project, headscale.New(headscale.Config{}).Capabilities(), low, suite.Options{}, names)
}

// Every device on every server as every account, against a table written by hand from
// the policy. Each refusal has its evidence, and the twins that get in are in the
// same table: the same account from another device, or the same device as another. So
// do the two that are asked for a check. A second run on the same lab, as in up, says
// the same: nobody completed a check, so the lab has none to remember.
func (f *fixture) theLoginTable(t *testing.T) {
	for range 2 {
		f.loginTable(t)
	}
}

func (f *fixture) loginTable(t *testing.T) {
	t.Helper()
	cfg := f.config()
	cfg.Matrix, cfg.Logins = f.matrix(), f.logins(t)
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	var began time.Time
	cfg.LoginsStart = func(n int, _ time.Duration) {
		if began = time.Now(); n != 144 {
			t.Errorf("%d logins are tried, want all 144", n)
		}
	}
	run := f.run(t, cfg, nil)
	t.Logf("the table took %s", time.Since(began).Round(100*time.Millisecond))
	for _, problem := range sshlogins.TableProblems(tableOf(run.Logins), true) {
		t.Error(problem)
	}
	if want := (LoginSummary{Accepted: 11, Check: 2, DeniedAtSSH: 23, DeniedAtNetwork: 108}); *run.Logins.Summary != want {
		t.Errorf("%+v, want %+v", *run.Logins.Summary, want)
	}
	if want := "SSH logins: 11 of the 144 tried were accepted. 2 were asked for a check. As root: 3 accepted."; run.Headline.Logins != want {
		t.Errorf("%q, want %q", run.Headline.Logins, want)
	}
	if len(run.Warnings) != 0 {
		t.Errorf("warnings %q", run.Warnings)
	}
	for _, l := range run.Logins.Cells {
		at := l.From + ">" + l.To + " " + l.Login
		port := cellAt(t, run, l.From+">"+l.To+":22").State
		switch l.came() {
		case loginIn, loginCheck, stoppedAtSSH: // the server answered it
			if !l.Outcome.Connected || port != CellOpen {
				t.Errorf("%s: %s, with the outcome %+v, and its port 22 is %s", at, l.State, l.Outcome, port)
			}
		case stoppedAtNetwork:
			if l.Outcome.Connected || port != CellClosed {
				t.Errorf("%s: %s, with the outcome %+v, and its port 22 is %s", at, l.State, l.Outcome, port)
			}
		}
		if (l.State == LoginDenied || l.State == LoginCheck) && (l.Control == nil || !l.Control.Alive) {
			t.Errorf("%s is %s, and its control is %+v", at, l.State, l.Control)
		}
	}
	if t.Failed() {
		for _, l := range run.Logins.Cells {
			t.Logf("%s>%s %s: %s %s %s %s", l.From, l.To, l.Login, l.State, l.StoppedAt, l.Cause, l.Reason)
		}
	}
}

// tableOf is a finished table as sshlogins.Table has it.
func tableOf(l *Logins) map[string]string {
	out := map[string]string{}
	for _, c := range l.Cells {
		out[c.From+">"+c.To+" "+c.Login] = strings.TrimSpace(string(c.State) + " " + c.StoppedAt)
	}
	return out
}

// nothingProven checks that a table has no login that was accepted, denied or asked
// for a check.
func nothingProven(t *testing.T, what string, l *Logins) {
	t.Helper()
	for at, got := range tableOf(l) {
		if got != "UNKNOWN" {
			t.Errorf("%s: %s is %s", what, at, got)
		}
	}
	if want := (LoginSummary{Unknown: 144}); *l.Summary != want {
		t.Errorf("%s: %+v, want %+v", what, *l.Summary, want)
	}
}

// One server answers as many logins at once as the table ever sends.
func (f *fixture) oneServerTakesManyLoginsAtOnce(t *testing.T) {
	var more []string
	for i := range 30 {
		more = append(more, fmt.Sprintf("extra%d", i))
	}
	cfg := f.config()
	cfg.Logins = f.logins(t, more...)
	// Only those that get an answer: the others would hold up the queue.
	cfg.Logins.Cells = slices.DeleteFunc(cfg.Logins.Cells, func(l suite.Login) bool {
		return l.To != "server" || l.From == "db" || l.From == "vault" || !strings.HasPrefix(l.As, "extra")
	})
	if n := len(cfg.Logins.Cells); n < 2*defaultMatrixParallel-8 {
		t.Fatalf("only %d logins, for %d at once", n, defaultMatrixParallel)
	}
	run := f.run(t, cfg, nil)
	for _, l := range run.Logins.Cells {
		if want := map[bool]string{true: loginIn, false: stoppedAtSSH}[l.From == "phone"]; l.came() != want {
			t.Errorf("%s as %s: %s %s (%s)", l.From, l.Login, l.State, l.StoppedAt, l.Reason)
		}
	}
}

// "Accepted" means it: the same login, with the same lack of any credential, opens
// a shell as that account. The runner itself never does.
func (f *fixture) acceptedLoginOpensAShell(t *testing.T) {
	// The runner's own word on them, which also makes the accounts.
	expectAll(t, f.run(t, f.config(), f.only(rootIn, deployIn, deskIn, phoneOut)), map[string]string{
		rootIn: "PASS", deployIn: "PASS", deskIn: "PASS", phoneOut: "PASS ssh by phone",
	})
	shell := func(from, to, as string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// The node carries the bytes, so they take its way into the tailnet.
		ours, theirs := net.Pipe()
		defer func() { _ = ours.Close() }()
		go func() {
			defer func() { _ = theirs.Close() }()
			_, _ = f.sb.Exec(ctx, node(t, f, from).Sandbox, sandbox.ExecSpec{Cmd: []string{"nc", node(t, f, to).IPv4.String(), "22"}, Stdin: theirs, Stdout: theirs})
		}()
		_ = ours.SetDeadline(time.Now().Add(15 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(ours, to, &ssh.ClientConfig{
			User:            as,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // G106: a lab's own server, over its own tailnet
			// Hang up on a refusal: nc doesn't pass on that the server did.
			BannerCallback: func(text string) error { return errors.New(text) },
		})
		if err != nil {
			return "", err
		}
		client := ssh.NewClient(c, chans, reqs)
		defer func() { _ = client.Close() }()
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		out, err := s.Output("id -un; hostname")
		return strings.Join(strings.Fields(string(out)), " "), err
	}
	host := func(name string) string {
		t.Helper()
		var out strings.Builder
		if code, err := f.sb.Exec(context.Background(), node(t, f, name).Sandbox, sandbox.ExecSpec{Cmd: []string{"hostname"}, Stdout: &out}); err != nil || code != 0 {
			t.Fatalf("hostname: %d %v", code, err)
		}
		return strings.TrimSpace(out.String())
	}
	for _, l := range [][3]string{{"laptop", "server", "root"}, {"phone", "server", "deploy"}, {"laptop", "desk", "alice"}} {
		if got, err := shell(l[0], l[1], l[2]); err != nil || got != l[2]+" "+host(l[1]) {
			t.Errorf("%s as %s on %s got a shell as %q, %v", l[0], l[2], l[1], got, err)
		}
	}
	// The control: the one it says is refused opens none.
	if got, err := shell("phone", "server", "root"); err == nil || !strings.Contains(err.Error(), "tailnet policy does not permit you") {
		t.Errorf("phone as root on server got a shell as %q, %v", got, err)
	}
}

// Without the account, the server refuses a login that the policy allows, with the
// policy's own words. That's never a deny.
func (f *fixture) aMissingAccountIsNeverADeny(t *testing.T) {
	names := []string{adminIn, deployIn, phoneOut}
	wrong := func(tests []suite.Planned) []suite.Planned {
		for i := range tests {
			if tests[i].Name == adminIn || tests[i].Name == deployIn {
				tests[i].Expect = suite.Deny
			}
		}
		return tests
	}
	// Deleted once the run has made them.
	cfg := f.config()
	cfg.afterDeclare = func() { f.sh(t, "server", "deluser admin && deluser deploy") }
	cfg.Logins = f.logins(t)
	run := f.run(t, cfg, wrong(f.only(names...)))
	// In the table too, none that a rule lets in as an account that's gone is refused.
	for at, want := range sshlogins.Table(true) {
		if got := tableOf(run.Logins)[at]; want == "accepted" && strings.Contains(at, ">server ") && (strings.HasSuffix(at, " admin") || strings.HasSuffix(at, " deploy")) {
			if got != "UNKNOWN" {
				t.Errorf("%s, without the account: %s", at, got)
			}
		} else if got != want {
			t.Errorf("%s: %s, want %s", at, got, want)
		}
	}
	expectAll(t, run, map[string]string{
		adminIn:  "UNKNOWN no-account",     // the rule names it: the server looks it up
		deployIn: "UNKNOWN ssh-may-accept", // autogroup:nonroot: the server says the policy forbids it
		phoneOut: "PASS ssh by phone",
	})
	if o := test(t, run, deployIn).Pairs[0].Halves[0].Outcome; o == nil || o.Outcome != agent.Denied {
		t.Errorf("the server's words for an account that's gone: %+v", o)
	}

	// Never made.
	f.sh(t, "server", "mv /usr/sbin/adduser /usr/sbin/adduser.away")
	run = f.run(t, f.config(), wrong(f.only(names...)))
	f.sh(t, "server", "mv /usr/sbin/adduser.away /usr/sbin/adduser")
	expectAll(t, run, map[string]string{adminIn: "UNKNOWN no-account", deployIn: "UNKNOWN no-account", phoneOut: "PASS ssh by phone"})
	if h := test(t, run, deployIn).Pairs[0].Halves[0]; h.Outcome != nil {
		t.Errorf("a login was tried as an account that can't be made: %+v", h)
	}
	for _, name := range []string{"admin", "deploy"} {
		if !slices.ContainsFunc(run.Warnings, func(w string) bool {
			return strings.HasPrefix(w, "the lab couldn't make the account "+name+" on server, so no login as it is tried there: ")
		}) {
			t.Errorf("no warning for %s in %q", name, run.Warnings)
		}
	}

	// The next run makes them again.
	expectAll(t, f.run(t, f.config(), f.only(names...)), map[string]string{adminIn: "PASS", deployIn: "PASS", phoneOut: "PASS ssh by phone"})
}

// headscale gives a rule with a localpart: login to its source's own devices too, so
// one that's only for tag:prod lets alice in to her desk, as root as well. The planner
// refuses those logins. Planned by rules that don't say so, each still gets in, and
// proves nothing: that's what a difference nobody knows of would look like (0067).
func (f *fixture) aLocalpartRuleReachesItsSourcesOwnDevices(t *testing.T) {
	const (
		bobs      = `{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:prod"], "users": ["autogroup:nonroot"]}`
		alices    = `{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["localpart:*@example.com", "root"]}`
		bobAsRoot = `{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:prod"], "users": ["root"]}`

		deskAlice, deskRoot, serverRoot = "laptop logs in to the desk as alice", "laptop can't log in to the desk as root", "laptop logs in to the server as root"
		phoneDeploy, phoneRoot, bobsOut = "phone logs in to the server as deploy", "phone can't log in to the server as root", "phone can't log in to the desk as root"
	)
	caps := headscale.New(headscale.Config{}).Capabilities()
	// plan reads a policy with these ssh rules, and lowers it.
	plan := func(rules ...string) ([]suite.Planned, engine.Lowering) {
		t.Helper()
		p := *f.project
		pol, err := policy.Parse(fmt.Appendf(nil, `{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["alice@example.com", "bob@example.com"],
			"dst": ["tag:prod", "alice@example.com"], "ip": ["tcp:22"]}], "ssh": [%s]}`, strings.Join(rules, ", ")))
		if err != nil {
			t.Fatal(err)
		}
		p.Tailnet.Policy = pol
		low, err := headscale.Lower(p.Tailnet)
		if err != nil || low.Refused() {
			t.Fatal(err, low.Err())
		}
		var tests []suite.Test
		for _, l := range [][5]string{
			{deskAlice, "laptop", "desk", "alice", suite.Allow}, {deskRoot, "laptop", "desk", "root", suite.Deny}, {serverRoot, "laptop", "server", "root", suite.Allow},
			{phoneDeploy, "phone", "server", "deploy", suite.Allow}, {phoneRoot, "phone", "server", "root", suite.Deny}, {bobsOut, "phone", "desk", "root", suite.Deny},
		} {
			tests = append(tests, suite.Test{Name: l[0], From: l[1], To: l[2], Port: 22, SSH: l[3], Expect: l[4], Source: suite.SourceTests, Where: "test", Protocols: []string{"tcp"}})
		}
		planned, err := suite.Build(&p, tests, caps, low)
		if err != nil {
			t.Fatal(err)
		}
		return planned, low
	}
	apply := func(low engine.Lowering) {
		t.Helper()
		if _, err := f.lab.(*headscale.Lab).Apply(context.Background(), low.Policy); err != nil {
			t.Fatal(err)
		}
	}
	planned, low := plan(bobs, alices)
	apply(low)
	// Bob's logins are nothing to do with alice's rule, so they run.
	expectAll(t, f.run(t, f.config(), planned), map[string]string{
		deskAlice: "REFUSED engine", deskRoot: "REFUSED engine", serverRoot: "REFUSED engine",
		phoneDeploy: "PASS", phoneRoot: "PASS ssh by phone", bobsOut: "PASS ssh by phone",
	})
	// The lab holds alice's rule, and the plan doesn't know. The other way round,
	// the plan has a rule for bob as root that the lab doesn't hold.
	unforeseen, _ := plan(bobs, bobAsRoot)
	run := f.run(t, f.config(), unforeseen)
	expectAll(t, run, map[string]string{
		deskAlice: "UNKNOWN ssh-rules-differ", deskRoot: "UNKNOWN ssh-rules-differ", serverRoot: "UNKNOWN ssh-rules-differ",
		phoneDeploy: "PASS", phoneRoot: "UNKNOWN ssh-rules-differ", bobsOut: "PASS ssh by phone",
	})
	for name, want := range map[string]agent.Outcome{deskAlice: agent.Success, deskRoot: agent.Success, serverRoot: agent.Success, phoneRoot: agent.Denied} {
		if o := test(t, run, name).Pairs[0].Halves[0].Outcome; o == nil || o.Outcome != want {
			t.Errorf("%s: the server's answer is %+v, want %s", name, o, want)
		}
	}
	if t.Failed() {
		s, err := f.lab.SSHServer(context.Background(), node(t, f, "desk"))
		t.Logf("desk's SSH server: %+v %v", s, err)
	}

	// The project's own policy again.
	low, err := headscale.Lower(f.project.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	apply(low)
}

// Another process that applies its own SSH policy during the run takes back every
// login, refused and accepted. This one lets phone in as root, and nobody else.
func (f *fixture) aReplacedSSHPolicyProvesNothing(t *testing.T) {
	names := []string{rootIn, phoneOut, laptopNotDB, vaultOut, opsHeldUp}
	cfg := f.config()
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	replace := func() {
		sb, err := docker.Attach(context.Background(), f.sb.RunID())
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = sb.Close() }()
		other, err := headscale.New(headscale.Config{Sandbox: sb}).Attach(context.Background(), sb.Nodes(), engine.PlanEveryDevice(f.project.Tailnet))
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := other.Apply(context.Background(), []byte(`{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["bob@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"]}],
			"ssh": [{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:prod"], "users": ["root"]}]}`)); err != nil {
			t.Error(err)
		}
	}
	restore := func() {
		t.Helper()
		low, err := headscale.Lower(f.project.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.lab.(*headscale.Lab).Apply(context.Background(), low.Policy); err != nil {
			t.Fatal(err)
		}
	}
	cfg.afterDeclare, cfg.Logins = replace, f.logins(t)
	cfg.LoginsStart = func(int, time.Duration) { t.Error("logins are tried under another policy") }
	run := f.run(t, cfg, f.only(names...))
	nothingProven(t, "replaced before the table", run.Logins)
	for _, name := range names {
		got := became(t, run, name)
		// phone gets in, and no rule of this project's says so.
		if name == phoneOut && got != "UNKNOWN ssh-rules-differ" ||
			name != phoneOut && got != "UNKNOWN unproved" && got != "UNKNOWN ssh-unreadable" && got != "UNKNOWN control-dead" && got != "UNKNOWN filter-may-admit" {
			t.Errorf("%s: %s (%s)", name, got, test(t, run, name).Reason)
		}
		if at := test(t, run, name).Pairs[0].stoppedAt(); at != "" {
			t.Errorf("%s still says it was refused at %s", name, at)
		}
	}
	if o := test(t, run, phoneOut).Pairs[0].Halves[0].Outcome; o == nil || o.Outcome != agent.Success {
		t.Errorf("phone as root, under the other policy: %+v", o)
	}
	if run.Exit != 2 {
		t.Errorf("exit %d, want 2: nothing is proven", run.Exit)
	}

	// Replaced while the logins are tried, it takes them back, and no test.
	restore()
	cfg = f.config()
	cfg.Holds, cfg.Logins = f.lab.(*headscale.Lab).StillHolds, f.logins(t)
	cfg.LoginsStart = func(int, time.Duration) { replace() }
	run = f.run(t, cfg, f.only(names...))
	nothingProven(t, "replaced during the table", run.Logins)
	if got := became(t, run, phoneOut); got != "PASS ssh by phone" {
		t.Errorf("%s: %s, though the policy held until after the tests", phoneOut, got)
	}

	// The project's own policy again.
	restore()
	expectAll(t, f.run(t, f.config(), f.only(names...)), map[string]string{
		rootIn: "PASS", phoneOut: "PASS ssh by phone", laptopNotDB: "PASS network by server", vaultOut: "PASS network by vault's client: on", opsHeldUp: "PASS",
	})
}

// opsPolicy is the project's policy with another action in its one rule for ops.
func (f *fixture) opsPolicy(t *testing.T, action string) (policy.File, engine.Lowering) {
	t.Helper()
	was := string(f.project.Tailnet.Policy.Raw)
	if strings.Count(was, `{"action": "check"`) != 1 {
		t.Fatal("the policy should have one rule with a check")
	}
	pol, err := policy.Parse([]byte(strings.Replace(was, `{"action": "check"`, `{"action": "`+action+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	tailnet := f.project.Tailnet
	tailnet.Policy = pol
	low, err := headscale.Lower(tailnet)
	if err != nil || low.Refused() {
		t.Fatal(err, low.Err())
	}
	return *pol, low
}

// A check counts only when the policy has the rule for it. Where the lab lets ops in
// and the plan demands a check, or the other way round, nothing passes or fails.
func (f *fixture) eachCheckCanFail(t *testing.T) {
	names := []string{opsHeldUp, wrongOpsIn, wrongOpsOut, rootIn}
	differs := map[string]string{
		opsHeldUp: "UNKNOWN ssh-rules-differ", wrongOpsIn: "UNKNOWN ssh-rules-differ", wrongOpsOut: "UNKNOWN ssh-rules-differ", rootIn: "PASS",
	}
	answered := func(run *Run, want agent.Outcome) {
		t.Helper()
		if o := test(t, run, opsHeldUp).Pairs[0].Halves[0].Outcome; o == nil || o.Outcome != want {
			t.Errorf("the server's answer to ops is %+v, want %s", o, want)
		}
	}
	accepts, low := f.opsPolicy(t, "accept")

	// The lab lets ops in, and the plan has the check.
	f.apply(t, low.Policy)
	defer f.putBack(t)
	run := f.run(t, f.config(), f.only(names...))
	expectAll(t, run, differs)
	answered(run, agent.Success)

	// The plan knows of it: then the check that was expected isn't there.
	p := *f.project
	p.Tailnet.Policy = &accepts
	var tests []suite.Test
	for _, pt := range f.only(names...) {
		tests = append(tests, pt.Test)
	}
	planned, err := suite.Build(&p, tests, headscale.New(headscale.Config{}).Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	expectAll(t, f.run(t, f.config(), planned), map[string]string{opsHeldUp: "FAIL", wrongOpsIn: "PASS", wrongOpsOut: "FAIL", rootIn: "PASS"})

	// The lab asks for the check, and the plan lets ops in.
	f.putBack(t)
	run = f.run(t, f.config(), planned)
	expectAll(t, run, differs)
	answered(run, agent.Check)
}

// A server keeps a check that it asked for, for up to 30 minutes, though the probe
// hangs up at once. The lab's headscale ends the oldest over 128, so they don't add up
// on a lab that stays up, and the server goes on answering. Without that limit, all
// 300 were held here (0075).
func (f *fixture) checksDontPileUp(t *testing.T) {
	const logins, atOnce, most = 300, 100, 128
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	expectAll(t, f.run(t, f.config(), f.only(opsHeldUp)), map[string]string{opsHeldUp: "PASS"}) // which makes the account
	r := newRunner(f.config())
	defer r.end()
	if err := r.declare(ctx); err != nil {
		t.Fatal(err)
	}
	came := make([]string, logins)
	var wg sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for i := range came {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			res, err := r.tryLogin(ctx, "laptop", "server", "ops")
			if came[i] = string(res.Outcome); err != nil {
				came[i] = err.Error()
			}
		}()
	}
	wg.Wait()
	for i, got := range came {
		if got != string(agent.Check) {
			t.Errorf("login %d of %d: %s", i+1, logins, got)
		}
	}
	held := func() int {
		t.Helper()
		var out strings.Builder
		if code, err := f.sb.Exec(ctx, node(t, f, "server").Sandbox, sandbox.ExecSpec{Cmd: []string{"tailscale", "debug", "daemon-goroutines"}, Stdout: &out}); err != nil || code != 0 {
			t.Fatalf("the client's goroutines: %d %v", code, err)
		}
		n := 0
		for _, g := range strings.Split(out.String(), "\n\n") {
			if strings.Contains(g, "fetchSSHAction") {
				n++
			}
		}
		return n
	}
	n := held()
	for deadline := time.Now().Add(10 * time.Second); n > most && time.Now().Before(deadline); n = held() {
		time.Sleep(200 * time.Millisecond)
	}
	// With none held, the count would show nothing.
	if n == 0 || n > most {
		t.Errorf("the server holds %d checks, want some, and at most %d", n, most)
	}
	t.Logf("after %d checks, the server holds %d", logins, n)
	expectAll(t, f.run(t, f.config(), f.only(opsHeldUp, rootIn)), map[string]string{opsHeldUp: "PASS", rootIn: "PASS"})
}

// The server asks the control plane for the text of a check. Without an answer it says
// nothing, which is no check, no deny and no login. One that needs no check still gets
// in.
func (f *fixture) aCheckNeedsTheControlPlane(t *testing.T) {
	names := []string{opsHeldUp, wrongOpsIn, wrongOpsOut, rootIn}
	paused := false
	resume := func() {
		if paused {
			paused = false
			f.docker(t, "unpause", headscale.ControlName)
		}
	}
	defer resume()
	cfg := f.config()
	cfg.afterDeclare = func() {
		f.docker(t, "pause", headscale.ControlName)
		paused = true
	}
	run := f.run(t, cfg, f.only(names...))
	resume()
	expectAll(t, run, map[string]string{opsHeldUp: "UNKNOWN silent", wrongOpsIn: "UNKNOWN silent", wrongOpsOut: "UNKNOWN silent", rootIn: "PASS"})
	expectAll(t, f.run(t, f.config(), f.only(opsHeldUp, rootIn)), map[string]string{opsHeldUp: "PASS", rootIn: "PASS"})
}

// A server whose Tailscale client is stuck refuses nobody, and costs no other
// server a result.
func (f *fixture) aPausedNodeIsNeverADeny(t *testing.T) {
	names := []string{rootIn, phoneOut, kioskOut, vaultOut, phoneNotDB, serverToDB, deskIn, opsHeldUp}
	cfg := f.config()
	cfg.afterDeclare = func() {
		for _, name := range []string{"server", "vault"} {
			f.sh(t, name, "pkill -STOP tailscaled")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	start := time.Now()
	cfg.Logins = f.logins(t)
	run, err := Execute(ctx, cfg, f.only(names...))
	for _, name := range []string{"server", "vault"} {
		f.sh(t, name, "pkill -CONT tailscaled")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the run took %s", time.Since(start).Round(time.Second))
	for _, name := range names {
		got := became(t, run, name)
		t.Logf("%s: %s", name, got)
		if name == deskIn && got != "PASS" || name != deskIn && !strings.HasPrefix(got, "UNKNOWN") {
			t.Errorf("%s: %s (%s)", name, got, test(t, run, name).Reason)
		}
	}
	for at, got := range tableOf(run.Logins) {
		want := sshlogins.Table(true)[at]
		if stuck := strings.Contains(at, ">server ") || strings.Contains(at, ">vault "); stuck && got != "UNKNOWN" || got != "UNKNOWN" && got != want {
			t.Errorf("with server and vault stuck, %s: %s, want %s", at, got, want)
		}
	}
	if ctx.Err() != nil || time.Since(start) > time.Minute {
		t.Error("it didn't end by itself in good time")
	}
	// Once a stuck client runs again, a path can need several seconds to carry packets,
	// longer than a login may take. A TSMP ping asks that alone, whatever the rules say.
	for _, path := range [][2]string{{"laptop", "server"}, {"phone", "server"}, {"kiosk", "server"}, {"server", "db"}} {
		f.sh(t, path[0], "for i in $(seq 30); do tailscale ping --tsmp --c 1 --timeout 1s "+path[1]+" && exit; sleep 0.2; done; exit 1")
	}
	expectAll(t, f.run(t, f.config(), f.only(names...)), map[string]string{
		rootIn: "PASS", phoneOut: "PASS ssh by phone", kioskOut: "PASS ssh by kiosk", vaultOut: "PASS network by vault's client: on",
		phoneNotDB: "PASS network by server", serverToDB: "PASS", opsHeldUp: "PASS",
	})
}

// A server that's off, or gone, is never a deny: not for who reaches its port, and
// not for who doesn't, when it's off for everybody.
func (f *fixture) aStoppedServerIsNeverADeny(t *testing.T) {
	names := []string{rootIn, phoneOut, laptopNotDB, vaultOut, deskIn, opsHeldUp}
	cfg := f.config()
	cfg.afterDeclare = func() {
		for _, name := range []string{"server", "db", "vault"} {
			f.sh(t, name, "tailscale set --ssh=false --accept-risk=lose-ssh")
		}
	}
	cfg.Logins = f.logins(t)
	run := f.run(t, cfg, f.only(names...))
	for at, got := range tableOf(run.Logins) {
		want := sshlogins.Table(true)[at]
		if off := !strings.Contains(at, ">desk "); off {
			want = "UNKNOWN"
		}
		if got != want {
			t.Errorf("with every server but desk's off, %s: %s, want %s", at, got, want)
		}
	}
	expectAll(t, run, map[string]string{
		rootIn:      "UNKNOWN target-refused",
		phoneOut:    "UNKNOWN target-refused",
		laptopNotDB: "UNKNOWN control-dead", // server reaches db, and gets no answer
		vaultOut:    "UNKNOWN control-dead", // nobody reaches vault, and its client says it's off
		deskIn:      "PASS",
		opsHeldUp:   "UNKNOWN target-refused",
	})
	if c := test(t, run, vaultOut).Pairs[0].Halves[0].Control; c == nil || c.Alive || c.SSHServer != "off" {
		t.Errorf("vault's control: %+v", c)
	}

	// Gone altogether. It's the last step: a node that restarts has lost its key.
	cfg = f.config()
	cfg.afterDeclare = func() {
		name := sandbox.ResourceName(f.sb.RunID(), "desk")
		if out, err := exec.CommandContext(context.Background(), "docker", "kill", name).CombinedOutput(); err != nil { //nolint:gosec // G204: this lab's own container
			t.Errorf("docker kill %s: %v %s", name, err, out)
		}
	}
	wrong := f.only(deskIn)
	wrong[0].Expect = suite.Deny
	if got := became(t, f.run(t, cfg, wrong), deskIn); got != "UNKNOWN moved" {
		t.Errorf("a login to a server that's gone: %s", got)
	}
}
