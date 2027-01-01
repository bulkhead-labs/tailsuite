//go:build integration && unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// A project with an exit node, through the commands: who gets to the internet is the
// policy's to decide, and nothing is said of it once the exit node is off. The steps
// share one lab, and run in order: the last one breaks it for good.
func TestProjectWithAnExitNode(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	dir := exitProject(t)
	t.Cleanup(func() {
		if st, ok, _ := readState(dir); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})
	const nobody = "Nobody gets out on another port"
	alice := []string{"Alice gets out over TCP", "Alice gets out over UDP", "Alice can ping the internet"}
	carol := []string{"Carol stays in over TCP", "Carol stays in over UDP", "Carol can't ping the internet"}
	all := append(slices.Concat(alice, carol), nobody)
	byName := func(t *testing.T, r *runner.Run) map[string]runner.TestResult {
		t.Helper()
		out := map[string]runner.TestResult{}
		for _, tr := range r.Tests {
			out[tr.Name] = tr
		}
		if len(out) != len(all) {
			t.Fatalf("%d results: %+v", len(out), r.Tests)
		}
		return out
	}
	// Only the first run has the matrix and the baseline too, which take most of its
	// time: the others pick every test of the project by name.
	resultsOf := func(t *testing.T, args ...string) (map[string]runner.TestResult, string, runner.Run) {
		t.Helper()
		_, out, errOut := runCmd(t, append([]string{"test", "--dir", dir}, args...)...)
		if strings.Contains(errOut, "starting one") {
			t.Fatalf("test started its own lab with up's running: %s", errOut)
		}
		r := savedResults(t, dir)
		return byName(t, &r), out, r
	}
	const theTests = "^(Alice|Carol|Nobody) "
	// decides checks a run in which one person's device gets out and the other's
	// doesn't, each by traffic that went to the stand-in or was seen not to.
	decides := func(t *testing.T, got map[string]runner.TestResult, out, in string, want runner.Result) {
		t.Helper()
		for i, name := range append(slices.Clone(alice), carol...) {
			tr := got[name]
			p := tr.Pairs[0]
			h := p.Halves[0]
			proto := []string{"tcp", "udp", "icmp"}[i%3]
			if tr.Result != want || p.To != model.Internet || p.Through == nil || p.Through.Router != "exit-1" || !p.Through.Internet || h.Protocol != proto {
				t.Errorf("%s: %s (%s) %+v, want %s over %s by exit-1", name, tr.Result, tr.Reason, p, want, proto)
				continue
			}
			switch p.From {
			case out:
				if h.Saw != "reached" || proto != "icmp" && h.Outcome.Peer != model.Internet {
					t.Errorf("%s: %s %s, answered by %+v", name, out, h.Saw, h.Outcome)
				}
			case in: // the control is the other person's device, by the same exit node
				if c := h.Control; h.Saw != "blocked" || c == nil || !c.Alive || c.From != out || c.OnLAN {
					t.Errorf("%s: %s %s, and the control is %+v", name, in, h.Saw, c)
				}
			default:
				t.Errorf("%s is from %s", name, p.From)
			}
		}
		// No device may, so what shows the stand-in up is the exit node, from its own side.
		var from []string
		for _, p := range got[nobody].Pairs {
			from = append(from, p.From)
			if c := p.Halves[0].Control; p.Result != runner.Pass || c == nil || !c.Alive || c.From != "exit-1" || !c.OnLAN {
				t.Errorf("%s, from %s: %s (%s), and the control is %+v", nobody, p.From, p.Result, p.Reason, c)
			}
		}
		if slices.Sort(from); !slices.Equal(from, []string{"desk", "laptop", "spare"}) {
			t.Errorf("%s is from %q", nobody, from)
		}
	}
	unproven := func(t *testing.T, got map[string]runner.TestResult, cause string) {
		t.Helper()
		for _, name := range all {
			for _, p := range got[name].Pairs {
				causes := []string{p.Cause}
				for _, h := range p.Halves {
					causes = append(causes, h.Cause)
				}
				if got[name].Result != runner.Unknown || p.Result != runner.Unknown || !slices.Contains(causes, cause) {
					t.Errorf("%s, from %s: %s (%s) for %q, want UNKNOWN for %s", name, p.From, p.Result, p.Reason, causes, cause)
				}
			}
		}
	}

	// The stand-in is made before the devices join, and up says nothing of it unless the
	// whole lab is ready.
	t.Run("a start that's cut short", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		made := make(chan bool, 1)
		go func() {
			defer cancel()
			for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if st, ok, _ := readState(dir); ok {
					if out, err := exec.CommandContext(ctx, "docker", "ps", "-q", "--filter", "name="+sandbox.ResourceName(st.Run, model.Internet)).Output(); err == nil && len(out) > 0 { //nolint:gosec // G204: this test's own lab
						made <- true
						return
					}
				}
			}
			made <- false
		}()
		var out, errOut bytes.Buffer
		code := run(ctx, []string{"up", "--dir", dir, "--no-browser"}, &out, &errOut)
		if !<-made {
			t.Fatalf("the stand-in was never made: exit %d\n%s%s", code, &out, &errOut)
		}
		if said := out.String() + errOut.String(); code == 0 || strings.Contains(said, "The lab is up") || strings.Contains(said, "stand-in for the internet") {
			t.Errorf("exit %d, and up says\n%s", code, said)
		}
		if _, ok, err := readState(dir); ok || err != nil {
			t.Errorf("it left a lab state (%v)", err)
		}
	})

	stop, upOut, upErr := startUp(t, dir)
	st, _, err := readState(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("up says what's behind the exit node", func(t *testing.T) {
		_, lab := attach(t, st)
		in, ok := lab.Internet()
		if !ok || st.Internet == nil || st.Internet.ExitNode != "exit-1" || !st.Internet.Range.Contains(in.IPv4) ||
			!slices.ContainsFunc(engine.StandInRanges(), func(r netip.Prefix) bool { return r.Contains(in.IPv4) }) {
			t.Fatalf("the stand-in is %+v, and the state has %+v", in, st.Internet)
		}
		if line := "    internet       " + in.IPv4.String() + ", the lab's stand-in for the internet\n"; !strings.Contains(upOut.String(), line) || strings.Contains(upOut.String(), "Nobody reaches it") {
			t.Errorf("up has no line %q, or says it's off:\n%s", line, upOut)
		}
		if said := upErr.String(); strings.Contains(said, "internal lab networks") || !strings.Contains(said, "The internet, behind an exit node, isn't in the matrix or the baseline yet (#173). Only your tests check the paths to it.") {
			t.Errorf("up says\n%s", said)
		}
	})

	t.Run("the policy decides", func(t *testing.T) {
		got, _, r := resultsOf(t)
		decides(t, got, "laptop", "desk", runner.Pass)
		// The rule for the internet opens no path between devices, and hides none.
		if s := r.Matrix.Summary; s == nil || s.Closed != 3 || s.Open+s.Unknown+s.Refused != 0 {
			t.Errorf("the matrix: %+v", s)
		}
	})
	t.Run("the rule moves to the other person", func(t *testing.T) {
		policy := filepath.Join(dir, project.PolicyFile)
		const forAlice, forCarol = `"src": ["alice@example.com"]`, `"src": ["carol@example.com"]`
		rewrite(t, policy, forAlice, forCarol)
		got, out, _ := resultsOf(t, "--run", theTests)
		decides(t, got, "desk", "laptop", runner.Fail) // each test now expects the opposite
		if !strings.Contains(out, "laptop → internet (behind exit-1)") {
			t.Errorf("test has no line for laptop:\n%s", out)
		}
		rewrite(t, policy, forCarol, forAlice)
	})

	t.Run("the route goes off in the middle of a run", func(t *testing.T) {
		p, o, err := load(dir, suite.Options{})
		if err != nil {
			t.Fatal(err)
		}
		e := headscale.New(headscale.Config{})
		low, err := e.Lower(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		planned, err := buildSuite(p, e.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planFor(e, p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		off := false
		cfg := runner.Config{Engine: e.Name(), Version: e.Version(), Project: p, Options: o, Progress: func(done, _ int) {
			if done == 0 && !off { // the policy and the routes are applied, and nothing has been sent
				off = true
				turnExitOff(t, st)
			}
		}}
		r, err := onUpsLab(t.Context(), dir, st, plan, low, planned, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !off {
			t.Fatal("the route never went off")
		}
		unproven(t, byName(t, r), "route-down")
		// The next command turns it on again, and the same denies are proven.
		got, _, _ := resultsOf(t, "--run", theTests)
		decides(t, got, "laptop", "desk", runner.Pass)
	})

	t.Run("taken out of tofu", func(t *testing.T) {
		values := filepath.Join(dir, project.TFVarsFile)
		rewrite(t, values, exitOn, exitOff)
		got, _, _ := resultsOf(t, "--run", theTests)
		unproven(t, got, suite.CauseRouteNotEnabled)
		_, lab := attach(t, st)
		if lab.ExitRouteOn(t.Context()) == nil {
			t.Error("exit-1 is still on")
		}
		rewrite(t, values, exitOff, exitOn)
	})

	// stops is a command that finds the lab to be another than the one it needs.
	stops := func(t *testing.T, says string) {
		t.Helper()
		if code, out, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, says) || !strings.Contains(errOut, "tailsuite down") || strings.Contains(out, "PASS") {
			t.Errorf("exit %d, want %q:\n%s%s", code, says, out, errOut)
		}
	}
	t.Run("a state that isn't the lab's", func(t *testing.T) {
		old := st
		old.Internet = nil // as a build from before exit nodes wrote it
		if err := writeState(dir, old); err != nil {
			t.Fatal(err)
		}
		stops(t, "has no stand-in for the internet, and the project needs one behind exit-1 now")
		moved := st
		for _, r := range engine.StandInRanges() {
			if !r.Overlaps(st.Internet.Range) {
				at := *st.Internet
				at.Range = netip.PrefixFrom(r.Addr(), at.Range.Bits())
				moved.Internet = &at
			}
		}
		if err := writeState(dir, moved); err != nil {
			t.Fatal(err)
		}
		stops(t, "and the plan has it at")
		if err := writeState(dir, st); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a broken guard", func(t *testing.T) {
		exit := sandbox.ResourceName(st.Run, "exit-1")
		dockerOut(t, "exec", exit, "ip", "rule", "del", "pref", "100", "iif", engine.TailnetInterface)
		if code, out, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "node exit-1: the guard around the lab isn't whole") {
			t.Errorf("exit %d:\n%s%s", code, out, errOut)
		}
		dockerOut(t, "exec", exit, "ip", "rule", "add", "pref", "100", "iif", engine.TailnetInterface, "lookup", "171")
	})
	t.Run("the stand-in is gone", func(t *testing.T) {
		sb, _ := attach(t, st)
		i := slices.IndexFunc(sb.Nodes(), func(n sandbox.Node) bool { return n.Name == model.Internet })
		if i < 0 {
			t.Fatalf("no container is the stand-in: %+v", sb.Nodes())
		}
		dockerOut(t, "rm", "-f", sb.Nodes()[i].ID)
		stops(t, "has no stand-in for the internet")
	})

	if code := stop(); code != 0 {
		t.Errorf("up: exit %d", code)
	}
	if left := dockerOut(t, "ps", "-aq", "--filter", "label="+sandbox.LabelRun+"="+st.Run) + dockerOut(t, "network", "ls", "-q", "--filter", "label="+sandbox.LabelRun+"="+st.Run); left != "" {
		t.Error("the lab left a container or a network behind")
	}
}

// turnExitOff takes exit-1's routes from headscale, as another process would, and
// waits until exit-1 has heard of it: until then it's as open as it was.
func turnExitOff(t *testing.T, st labState) {
	sb, lab := attach(t, st)
	nodes := sb.Nodes()
	control := nodes[slices.IndexFunc(nodes, func(n sandbox.Node) bool { return n.Role == sandbox.RoleService })]
	headscale := func(args ...string) string {
		var out, words strings.Builder
		code, err := sb.Exec(t.Context(), control, sandbox.ExecSpec{Cmd: append([]string{"headscale"}, args...), Stdout: &out, Stderr: &words})
		if err != nil || code != 0 {
			t.Errorf("headscale %q: %d %v %s", args, code, err, words.String())
		}
		return out.String()
	}
	var listed []struct {
		ID   json.Number `json:"id"`
		Name string      `json:"given_name"`
	}
	if err := json.Unmarshal([]byte(headscale("nodes", "list", "-o", "json")), &listed); err != nil {
		t.Error(err)
	}
	for _, n := range listed {
		if n.Name == "exit-1" {
			headscale("nodes", "approve-routes", "--identifier", n.ID.String(), "--routes", "")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for lab.ExitRouteOn(ctx) == nil {
		time.Sleep(100 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Error("exit-1 is still on after 30 s")
	}
}
