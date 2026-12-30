package suite

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// runsSSH gives devices of a project ssh: true.
func runsSSH(p *project.Project, devices ...string) {
	p.Lab.Devices = maps.Clone(p.Lab.Devices)
	p.Tailnet.Devices = slices.Clone(p.Tailnet.Devices)
	for _, name := range devices {
		d := p.Lab.Devices[name]
		d.SSH = true
		p.Lab.Devices[name] = d
		for i := range p.Tailnet.Devices {
			if p.Tailnet.Devices[i].Name == name {
				p.Tailnet.Devices[i].SSH = true
			}
		}
	}
}

// withSSH is an engine's capabilities once it can try a login, and withoutSSH as
// long as it can't. Nothing else changes, and neither asks what the engine's own
// row says today.
func withSSH(caps engine.Capabilities) engine.Capabilities    { return sshRow(caps, engine.Native) }
func withoutSSH(caps engine.Capabilities) engine.Capabilities { return sshRow(caps, engine.Refused) }

func sshRow(caps engine.Capabilities, s engine.Support) engine.Capabilities {
	caps = slices.Clone(caps)
	for i := range caps {
		if caps[i].Capability == engine.SSH {
			caps[i].Support = s
		}
	}
	return caps
}

// Only the ssh rules that could be about a login refuse it, and each for its own
// reason (#221). What nobody can tell could be about any login.
func TestNeedsByLogin(t *testing.T) {
	rule := func(action, users string) string {
		return `{"action": "` + action + `", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": [` + users + `]}`
	}
	const alices = `"src": ["alice@example.com"], "dst": ["tag:prod"], `
	accept := rule("accept", `"root", "deploy"`)
	for name, c := range map[string]struct {
		rule string
		// want is why each login is REFUSED: its capability and where it's from,
		// or "" when nothing refuses it.
		root, deploy string
	}{
		"a plain rule":                {rule("accept", `"root"`), "", ""},
		"every account but root":      {rule("accept", `"autogroup:nonroot"`), "", ""},
		"a check for root":            {rule("check", `"root"`), "ssh-check /ssh/1", ""},
		"a check for the others":      {rule("check", `"autogroup:nonroot"`), "", "ssh-check /ssh/1"},
		"a check for both":            {rule("check", `"deploy", "root"`), "ssh-check /ssh/1", "ssh-check /ssh/1"},
		"a check for somebody else":   {rule("check", `"ops"`), "", ""},
		"a login tied to its source":  {rule("accept", `"localpart:*@example.com"`), "ssh-localpart /ssh/1", "ssh-localpart /ssh/1"},
		"a domain nobody has":         {rule("accept", `"localpart:*@elsewhere.example"`), "ssh-localpart /ssh/1", "ssh-localpart /ssh/1"},
		"a name in capitals":          {rule("accept", `"Root"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"a number":                    {rule("accept", `"ops", "123"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"an email address":            {rule("accept", `"alice@example.com"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"an unknown autogroup":        {rule("accept", `"autogroup:member"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"a tag":                       {rule("accept", `"tag:prod"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"a local part of no form":     {rule("accept", `"localpart:alice"`), "unclear-name /ssh/1", "unclear-name /ssh/1"},
		"a check and an odd name":     {rule("check", `"Root"`), "ssh-check /ssh/1 unclear-name /ssh/1", "ssh-check /ssh/1 unclear-name /ssh/1"},
		"a recorder for root":         {`{"action": "accept", ` + alices + `"users": ["root"], "recorder": ["tag:db"]}`, "ssh-recording /ssh/1/recorder", ""},
		"a posture for the others":    {`{"action": "accept", ` + alices + `"users": ["autogroup:nonroot"], "srcPosture": ["posture:a"]}`, "", "posture /ssh/1 posture /ssh/1/srcPosture"},
		"members, as root":            {`{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:prod"], "users": ["root"]}`, "autogroup-member /ssh/1", ""},
		"a rule headscale can't take": {`{"action": "accept", "src": ["*"], "dst": ["tag:prod"], "users": ["deploy"]}`, "", "ssh /ssh/1"},
		"a check for another source":  {`{"action": "check", "src": ["bob@example.com"], "dst": ["tag:prod"], "users": ["root"]}`, "", ""},
		"a check on another device":   {`{"action": "check", ` + strings.Replace(alices, "prod", "db", 1) + `"users": ["root"]}`, "", ""},
	} {
		p, caps, low := sshLab(t, "headscale", sshforms.Policy(accept, c.rule))
		if low.Refused() {
			t.Fatalf("%s: %v", name, low.Err())
		}
		pl := NewPlanner(p.Tailnet, withSSH(caps), low)
		for login, want := range map[string]string{"root": c.root, "deploy": c.deploy} {
			n := pl.Needs(Test{SSH: login, Port: 22, Expect: Deny}, Pair{From: "laptop", To: "server"})
			var got []string
			for i, r := range n.Refusals {
				got = append(got, string(r.Capability)+" "+r.Rule)
				if n.Refused[i] == "" || (r.Capability == UnclearName) != (r.Engine == "" && strings.Contains(r.Reason, "write an account's name, such as root or deploy")) {
					t.Errorf("%s, as %s: %+v (%s)", name, login, r, n.Refused[i])
				}
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s, as %s: refused for %q, want %q (%q)", name, login, got, want, n.Refused)
			}
			// The engine as it is refuses them all.
			if n := NewPlanner(p.Tailnet, withoutSSH(caps), low).Needs(Test{SSH: login, Port: 22, Expect: Deny}, Pair{From: "laptop", To: "server"}); !slices.ContainsFunc(n.Refusals, func(r Refusal) bool { return r.Capability == engine.SSH && r.Rule == "" }) {
				t.Errorf("%s, as %s: not refused by an engine that has no SSH: %+v", name, login, n)
			}
		}
	}
	// A login that isn't one account could be any, so every rule counts.
	p, caps, low := sshLab(t, "headscale", sshforms.Policy(accept, rule("check", `"ops"`)))
	n := NewPlanner(p.Tailnet, withSSH(caps), low).Needs(Test{SSH: "localpart:*@example.com", Port: 22, Expect: Allow}, Pair{From: "laptop", To: "server"})
	if got := fmt.Sprint(n.Refusals); !strings.Contains(got, "ssh-check /ssh/1") || !strings.Contains(got, "ssh-localpart") {
		t.Errorf("a login tied to its source: %s", got)
	}
}

// The rules that could let a login in are listed, whatever they need of an
// engine: they're all that could, and a test with no login has none (0065).
func TestSSHRulesOfALogin(t *testing.T) {
	rule := func(action, src, dst, users string) string {
		return fmt.Sprintf(`{"action": %q, "src": [%s], "dst": [%q], "users": [%q]}`, action, src, dst, users)
	}
	p, caps, low := sshLab(t, "headscale", sshforms.Policy(
		rule("accept", `"alice@example.com"`, "tag:prod", "root"),
		rule("accept", `"group:eng"`, "tag:prod", "autogroup:nonroot"),
		rule("check", `"alice@example.com"`, "tag:prod", "root"),
		rule("accept", `"alice@example.com"`, "tag:prod", "localpart:*@example.com"),
		rule("accept", `"bob@example.com"`, "tag:prod", "root"),
		rule("accept", `"alice@example.com"`, "tag:db", "root"),
		rule("accept", ``, "tag:prod", "root"),
		rule("accept", `"alice "`, "tag:prod", "deploy"),
	))
	for _, c := range []struct {
		login, from, to, want string
	}{
		{"root", "laptop", "server", "[/ssh/0 /ssh/2 /ssh/3]"},
		{"deploy", "laptop", "server", "[/ssh/1 /ssh/3 /ssh/7]"}, // nobody can tell who "alice " is
		{"root", "bobs-laptop", "server", "[/ssh/4]"},
		{"root", "laptop", "db", "[/ssh/5]"},
		{"root", "server", "db", "[]"},
		{"", "laptop", "server", "[]"},
	} {
		for _, caps := range []engine.Capabilities{withSSH(caps), withoutSSH(caps)} {
			n := NewPlanner(p.Tailnet, caps, low).Needs(Test{SSH: c.login, Port: 22}, Pair{From: c.from, To: c.to})
			if got := fmt.Sprint(n.SSHRules); got != c.want {
				t.Errorf("%s to %s as %q: %s, want %s", c.from, c.to, c.login, got, c.want)
			}
		}
	}
}

// serverProject is the startup project with Tailscale's SSH server on server, and
// a policy where alice may reach every port of it.
func serverProject(t *testing.T) (*project.Project, engine.Capabilities, engine.Lowering) {
	t.Helper()
	p, _ := startup(t)
	f, err := policy.Parse([]byte(`{"tagOwners": {"tag:prod": [], "tag:db": []}, "grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["*"]}, {"src": ["*"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p.Tailnet.Policy = f
	runsSSH(p, "server")
	low, err := headscale.Lower(p.Tailnet)
	if err != nil || low.Refused() {
		t.Fatal(err, low.Err())
	}
	return p, headscale.New(headscale.Config{}).Capabilities(), low
}

// Tailscale's SSH server is what listens on port 22 of a device with ssh: true:
// in the matrix, in the baseline, and for a test without a login. An engine that
// can't run it refuses each of those paths, and no other.
func TestSSHServerIsPort22(t *testing.T) {
	p, caps, low := serverProject(t)
	for _, able := range []bool{true, false} {
		if able {
			caps = withSSH(caps)
		} else {
			caps = withoutSSH(caps)
		}
		refused := func(n Needs) bool {
			return slices.ContainsFunc(n.Refusals, func(r Refusal) bool {
				return r == Refusal{Engine: "headscale", Capability: engine.SSH}
			}) && !n.OpenProvable && slices.Contains(n.All, engine.SSH)
		}
		cells := 0
		for _, c := range BuildMatrix(p, caps, low, Options{}).Cells {
			at22 := c.To == "server" && c.Port == 22
			if at22 {
				cells++
			}
			if at22 && (c.Probe != "ssh" || c.Protocol != "tcp") || at22 != (c.Probe == "ssh") {
				t.Errorf("%s to %s on %d is probed as %s over %s", c.From, c.To, c.Port, c.Probe, c.Protocol)
			}
			if len(c.Needs.Refused) > 0 != (at22 && !able) || at22 && !able && !refused(c.Needs) {
				t.Errorf("able %v: %s to %s on %d: %+v", able, c.From, c.To, c.Port, c.Needs)
			}
		}
		if cells != 3 {
			t.Errorf("%d cells for port 22 of server, want one from each other device", cells)
		}

		// The baseline tries it, and puts no stand-in there.
		pack, err := BaselineTests()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, path := range BuildBaseline(p, caps, low, nil, pack).Paths {
			if path.Port != 22 {
				continue
			}
			at := path.To == "server"
			found = found || at
			if path.StandIn == at || (path.Probe == "ssh") != at || refused(path.Needs) != (at && !able) {
				t.Errorf("able %v: the baseline's path %s to %s: %+v", able, path.From, path.To, path)
			}
		}
		if !found {
			t.Error("the baseline has no path to server's port 22")
		}

		// A test without a login, however it's written, is of the server too.
		base := Test{Name: "a", From: "laptop", To: "server", Port: 22, Expect: Allow, Source: SourceTests}
		for name, edit := range map[string]func(*Test){
			"no probe":       func(*Test) {},
			"probe: tcp":     func(tst *Test) { tst.Probe, tst.Protocols = "tcp", []string{"tcp"} },
			"the policy's":   func(tst *Test) { tst.Source, tst.Protocols = SourcePolicy, []string{"tcp", "udp"} },
			"with the login": func(tst *Test) { tst.SSH, tst.Protocols = "root", []string{"tcp"} },
		} {
			tst := base
			edit(&tst)
			planned, err := Build(p, []Test{tst}, caps, low)
			if err != nil || len(planned[0].Pairs) != 1 || planned[0].Protocols[0] != "tcp" {
				t.Errorf("%s: %+v %v", name, planned, err)
				continue
			}
			pair := planned[0].Pairs[0]
			if pair.Probe != "ssh" || pair.ProbeFor("tcp") != "ssh" || (tst.Source == SourcePolicy) != slices.Equal(pair.NoListener, []string{"udp"}) || refused(pair.Needs) != !able || !slices.Contains(planned[0].AllLabels, "needs:ssh") {
				t.Errorf("%s, able %v: %+v (%v)", name, able, pair, planned[0].AllLabels)
			}
		}
	}

	// It doesn't speak HTTP, so nothing would tell a deny from a server that
	// can't be asked that way.
	web := Test{Name: "a", From: "laptop", To: "server", Port: 22, Probe: "http", Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}
	if _, err := Build(p, []Test{web}, caps, low); err == nil || !strings.Contains(err.Error(), "take out `probe: http`") {
		t.Errorf("over HTTP: %v", err)
	}
	// Beside a UDP listener on the port, what to write is a probe that exists.
	listen(p, "server", project.Listen{Proto: "udp", Port: 22})
	both := Test{Name: "a", From: "laptop", To: "server", Port: 22, Expect: Deny, Source: SourceTests}
	if _, err := Build(p, []Test{both}, caps, low); err == nil || !strings.Contains(err.Error(), "with `probe: udp` or `probe: tcp`") {
		t.Errorf("beside UDP: %v", err)
	}
	// UDP 22 of the same device isn't the SSH server.
	udp := both
	udp.Probe, udp.Protocols = "udp", []string{"udp"}
	if planned, err := Build(p, []Test{udp}, caps, low); err != nil || planned[0].Pairs[0].Probe != "udp" || len(planned[0].Pairs[0].Needs.Refused) != 0 {
		t.Errorf("over UDP: %+v %v", planned, err)
	}
}

// A login needs a device that runs the server, and a name the lab can have an
// account for. In the user's own test anything else is a load error that says
// what to write, and in the policy's it's UNKNOWN.
func TestSSHTestNeedsAServer(t *testing.T) {
	p, caps, low := serverProject(t)
	// A listener that isn't Tailscale's SSH server takes no login.
	listen(p, "db", project.Listen{Proto: "tcp", Port: 22})
	for name, c := range map[string]struct {
		to, login, cause, says string
	}{
		"no server":              {"db", "root", "no-ssh-server", "db runs no Tailscale SSH server in the lab, so nobody can log in there; add `ssh: true` under devices.db in lab.yaml"},
		"capitals":               {"server", "Root", "unclear-name", "its login is Root, and the lab can't make an account with that name"},
		"a number":               {"server", "123", "unclear-name", "its login is 123, "},
		"an email address":       {"server", "alice@example.com", "unclear-name", "its login is alice@example.com, "},
		"a space":                {"server", " root", "unclear-name", `its login is " root", `},
		"every account but root": {"server", "autogroup:nonroot", "unclear-name", "its login is autogroup:nonroot, which is every account but root: write one of them"},
		"tailsuite's own marker": {"server", "tailsuite-marker-41234", "unclear-name", "tailsuite keeps the names that start with tailsuite-marker- for itself"},
		"a local part":           {"server", "localpart:alice", "unclear-name", "its login is localpart:alice, "},
	} {
		tst := Test{Name: "a", From: "laptop", To: c.to, Port: 22, SSH: c.login, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}
		_, err := Build(p, []Test{tst}, withSSH(caps), low)
		if err == nil || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "listen:") {
			t.Errorf("%s: %v, want a load error with %q", name, err, c.says)
		}
		tst.Source = SourcePolicy
		planned, err := Build(p, []Test{tst}, withSSH(caps), low)
		if err != nil || planned[0].Cause != c.cause || !strings.Contains(planned[0].Unknown, c.says) || len(planned[0].Pairs) != 0 {
			t.Errorf("%s, in the policy's: %+v %v, want UNKNOWN for %s", name, planned, err, c.cause)
		}
	}
	// The controls: an account's name runs, and one tied to the source's login is
	// for the engine to refuse.
	for login, refused := range map[string]bool{"root": false, "deploy": false, "localpart:*@example.com": true} {
		tst := Test{Name: "a", From: "laptop", To: "server", Port: 22, SSH: login, Expect: Allow, Source: SourceTests, Protocols: []string{"tcp"}}
		planned, err := Build(p, []Test{tst}, withSSH(caps), low)
		if err != nil || len(planned[0].Pairs) != 1 || len(planned[0].Pairs[0].Needs.Refused) > 0 != refused {
			t.Errorf("%s: %+v %v", login, planned, err)
		}
	}
	// A login on a port that isn't 22 has no server, whatever listens there.
	tst := Test{Name: "a", From: "laptop", To: "server", Port: 80, SSH: "root", Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}
	if _, err := Build(p, []Test{tst}, withSSH(caps), low); err == nil {
		t.Error("a login on port 80 loads")
	}
}

// testdata/logins is the project that the runner's lab tests run. Everything in it
// can be tried once headscale's ssh row is native, but for the login that asks for
// a check, and until then each path to an SSH server is REFUSED.
func TestTheLoginsProjectLoads(t *testing.T) {
	p, err := project.Load("testdata/logins")
	if err != nil {
		t.Fatal(err)
	}
	low, err := headscale.Lower(p.Tailnet)
	// headscale's copy keeps every rule: only the policy's own tests are left out.
	if err != nil || low.Refused() || len(low.Changes) != 1 || low.Changes[0].Pointer != "/sshTests" {
		t.Fatalf("%v %v %+v", err, low.Err(), low.Changes)
	}
	tests, err := ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, PolicyTests(p.Tailnet.Policy)...)
	caps := headscale.New(headscale.Config{}).Capabilities()
	able, err := Build(p, tests, withSSH(caps), low)
	if err != nil {
		t.Fatal(err)
	}
	unable, err := Build(p, tests, withoutSSH(caps), low)
	if err != nil || len(able) != 15 {
		t.Fatalf("%d tests, %v", len(able), err)
	}
	for i, pt := range able {
		if len(pt.Pairs) != 1 || pt.Unknown != "" || pt.Pairs[0].Probe != "ssh" {
			t.Errorf("%s: %+v", pt.Name, pt)
			continue
		}
		if got := len(pt.Pairs[0].Needs.Refused) > 0; got != (pt.SSH == "ops") {
			t.Errorf("%s: refused %v: %q", pt.Name, got, pt.Pairs[0].Needs.Refused)
		}
		if len(unable[i].Pairs[0].Needs.Refused) == 0 {
			t.Errorf("%s can be tried on an engine with no SSH", pt.Name)
		}
	}
	if got, want := strings.Join(Accounts(p.Tailnet.Policy, able), " "), "admin alice deploy ops root"; got != want {
		t.Errorf("accounts %q, want %q", got, want)
	}
}

// The accounts are every plain login that a rule or a test names, once each.
func TestAccountsARunNeeds(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"ssh": [{"action": "accept", "src": ["tag:a"], "dst": ["tag:b"], "users": ["root", "deploy", "autogroup:nonroot", "localpart:*@example.com", "Root", "123"]},
			{"action": "check", "src": ["tag:a"], "dst": ["tag:b"], "users": ["ops", "deploy"]}],
		"sshTests": [{"src": "tag:a", "dst": ["tag:b"], "accept": ["web-1"], "check": ["db.1", null], "deny": ["_svc", "alice@example.com"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tests := []Planned{{Test: Test{SSH: "ci"}}, {Test: Test{SSH: "ci"}}, {}, {Test: Test{SSH: "tailsuite-marker-1"}}}
	if got, want := strings.Join(Accounts(f, tests), " "), "_svc ci db.1 deploy ops root web-1"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := Accounts(nil, nil); len(got) != 0 {
		t.Errorf("%q for no policy and no test", got)
	}
}
