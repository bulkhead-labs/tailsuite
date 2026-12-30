//go:build integration && unix

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// dockerOut is what a docker command says.
func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "docker", args...).CombinedOutput() //nolint:gosec // G204: this test's own arguments
	if err != nil {
		t.Fatalf("docker %q: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A project with two LANs, one of them with its route off, through the commands. The
// steps share one lab, and run in order: the last one breaks it for good.
func TestProjectWithLANs(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	// Ranges that no other test has, so that what's left of one isn't in the way.
	dir := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(officeProject(t, nil))); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{project.LabFile, project.PolicyFile, project.TFVarsFile, filepath.Join("tests", "office.yaml")} {
			path := filepath.Join(dir, file)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.NewReplacer("10.20.0.", "10.24.0.", "10.30.", "10.25.").Replace(string(b))), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}, nil)
	values := filepath.Join(dir, project.TFVarsFile)
	t.Cleanup(func() {
		if st, ok, _ := readState(dir); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})
	// resultsOf runs the suite on the lab that's up.
	resultsOf := func(t *testing.T) map[string]runner.TestResult {
		t.Helper()
		_, out, errOut := runCmd(t, "test", "--dir", dir, "--json")
		if strings.Contains(errOut, "starting one") {
			t.Fatalf("test started its own lab with up's running: %s", errOut)
		}
		all := map[string]runner.TestResult{}
		for _, tr := range results(t, out).Tests {
			all[tr.Name] = tr
		}
		if len(all) != 5 {
			t.Fatalf("%d results: %s\n%s", len(all), out, errOut)
		}
		return all
	}
	const (
		prints, noPrint, noShell = "The office can print", "Guests can't print", "Nobody opens the printer's shell"
		site, noSite             = "The office reaches the site", "Guests can't reach the site"
	)
	want := func(t *testing.T, want map[string]runner.Result) {
		t.Helper()
		for name, tr := range resultsOf(t) {
			if tr.Result != want[name] {
				t.Errorf("%s: %s (%s), want %s", name, tr.Result, tr.Reason, want[name])
			}
		}
	}
	proven := map[string]runner.Result{prints: runner.Pass, noPrint: runner.Pass, noShell: runner.Pass, site: runner.Pass, noSite: runner.Pass}

	t.Run("TestUpStopsOnARangeInUse", func(t *testing.T) {
		name := fmt.Sprintf("tailsuite-test-in-use-%d", time.Now().UnixNano())
		dockerOut(t, "network", "create", "--internal", "--subnet", "10.24.0.64/26", name)
		defer dockerOut(t, "network", "rm", name)
		// Every network and container of this computer, but none of their names in
		// what a failure prints.
		all := func() string {
			return dockerOut(t, "network", "ls", "-q", "--no-trunc") + "\n" + dockerOut(t, "ps", "-aq", "--no-trunc", "--filter", "label="+sandbox.LabelRun)
		}
		before := all()
		for _, args := range [][]string{{"up", "--no-browser"}, {"up", "--detach", "--no-browser"}, {"test"}, {"diff", "--base", "HEAD"}} {
			code, _, errOut := runCmd(t, append(args, "--dir", dir)...)
			says := `lan office: Docker's network "` + name + `" already has 10.24.0.64/26, and Docker can't hold 10.24.0.0/24 beside it. Remove that network, or give it another range, and run this again. Nothing was created.`
			if code != exitCouldNotRun || !strings.Contains(errOut, says) {
				t.Errorf("%q: exit %d, and says\n%s", args, code, errOut)
			}
			if _, ok, err := readState(dir); ok || err != nil {
				t.Errorf("%q left a lab state (%v)", args, err)
			}
		}
		if all() != before {
			t.Error("a network or a container came or went")
		}
	})

	stop, upOut, upErr := startUp(t, dir)
	st, _, err := readState(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("TestFirstRunProvesALAN", func(t *testing.T) {
		// 0042's warning is about networks that this lab doesn't have (0068).
		if said := upErr.String(); strings.Contains(said, "internal lab networks") || !strings.Contains(said, "tailsuite: warning: "+onlyYourTests) {
			t.Errorf("up says\n%s", said)
		}
		for _, line := range []string{"    printer        10.24.0.15, on the LAN office behind it\n", "    scale          10.25.4.9, on the LAN depot behind it\n"} {
			if !strings.Contains(upOut.String(), line) {
				t.Errorf("up has no line %q:\n%s", line, upOut)
			}
		}
		all := resultsOf(t)
		for name, tr := range all {
			if tr.Result != runner.Pass {
				t.Errorf("%s: %s (%s)", name, tr.Result, tr.Reason)
			}
		}
		if h := all[prints].Pairs[0].Halves[0]; h.Outcome.Peer != "printer" {
			t.Errorf("%s: answered by %q", prints, h.Outcome.Peer)
		}
		if c := all[noPrint].Pairs[0].Halves[0].Control; c == nil || !c.Alive || c.From != "laptop" || c.OnLAN {
			t.Errorf("%s: the control is %+v", noPrint, c)
		}
		var from []string
		for _, p := range all[noShell].Pairs {
			from = append(from, p.From)
			if c := p.Halves[0].Control; c == nil || !c.Alive || c.From != "office-router" || !c.OnLAN {
				t.Errorf("%s, from %s: the control is %+v", noShell, p.From, c)
			}
		}
		if slices.Sort(from); !slices.Equal(from, []string{"depot-router", "guest", "laptop", "server"}) {
			t.Errorf("%s is from %q", noShell, from)
		}
	})

	t.Run("TestARouteTakenOutOfTofuIsOff", func(t *testing.T) {
		rewrite(t, values, `routes = ["10.24.0.0/24"]`, `routes = []`)
		want(t, map[string]runner.Result{prints: runner.Unknown, noPrint: runner.Unknown, noShell: runner.Unknown, site: runner.Pass, noSite: runner.Pass})
		_, lab := attach(t, st)
		for _, n := range lab.Nodes() {
			nm, err := lab.Netmap(t.Context(), n)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range nm.Peers {
				if len(p.Routes) != 0 {
					t.Errorf("%s still has the routes %v", n.Name, p.Routes)
				}
			}
		}
		rewrite(t, values, `routes = []`, `routes = ["10.24.0.0/24"]`)
		want(t, proven)
	})

	t.Run("a changed LAN is another lab", func(t *testing.T) {
		labFile := filepath.Join(dir, project.LabFile)
		rewrite(t, labFile, "ip: 10.24.0.40", "ip: 10.24.0.41")
		if code, _, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "changed a device or a LAN since the lab came up") {
			t.Errorf("exit %d: %s", code, errOut)
		}
		rewrite(t, labFile, "ip: 10.24.0.41", "ip: 10.24.0.40")
	})

	// It has lost its key, so it's no longer on the tailnet, and its guard.
	t.Run("TestARestartedRouterIsNotTrusted", func(t *testing.T) {
		dockerOut(t, "restart", "-t", "1", sandbox.ResourceName(st.Run, "office-router"))
		if code, _, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "node office-router") || !strings.Contains(errOut, "tailsuite down") {
			t.Errorf("exit %d: %s", code, errOut)
		}
	})

	if code := stop(); code != 0 {
		t.Errorf("up: exit %d", code)
	}
	if left := dockerOut(t, "ps", "-aq", "--filter", "label="+sandbox.LabelRun+"="+st.Run) + dockerOut(t, "network", "ls", "-q", "--filter", "label="+sandbox.LabelRun+"="+st.Run); left != "" {
		t.Error("the lab left a container or a network behind")
	}
}
