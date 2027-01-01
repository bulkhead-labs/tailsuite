package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/templates"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

func runCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// initProject writes the startup template into a new folder.
func initProject(t *testing.T) string {
	t.Helper()
	return initTemplate(t, "startup")
}

// initTemplate writes a template into a new folder.
func initTemplate(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "my-tailnet")
	if code, _, errOut := runCmd(t, "init", "--template", name, dir); code != 0 {
		t.Fatalf("init --template %s: exit %d: %s", name, code, errOut)
	}
	return dir
}

// eachTemplate runs a test on every template in the binary.
func eachTemplate(t *testing.T, test func(t *testing.T, name string)) {
	t.Helper()
	for _, name := range templates.Names() {
		t.Run(name, func(t *testing.T) { test(t, name) })
	}
}

func TestInitWritesAProjectThatLoadsAndPlans(t *testing.T) {
	eachTemplate(t, testInitLoadsAndPlans)
}

func testInitLoadsAndPlans(t *testing.T, name string) {
	dir := initTemplate(t, name)
	for _, f := range []string{"policy.hujson", "lab.yaml", "tests/" + name + ".yaml", "tofu/tailnet.auto.tfvars", "tofu/tailsuite.tf", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("init didn't write %s: %v", f, err)
		}
	}
	gi, _ := os.ReadFile(filepath.Join(dir, ".gitignore"))
	if !strings.Contains(string(gi), "/.tailsuite/") {
		t.Errorf(".gitignore = %q, want it to ignore .tailsuite/", gi)
	}
	p, o, err := load(dir, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := headscale.New(headscale.Config{})
	low, err := e.Lower(p.Tailnet)
	if err != nil || low.Err() != nil {
		t.Fatalf("lowering the template: %v %v", err, low.Err())
	}
	planned, _, err := plan(p, e.Capabilities(), low, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) == 0 {
		t.Error("the template plans no tests")
	}
}

func TestTailscaleLowersAndPlansTheTemplate(t *testing.T) {
	eachTemplate(t, testTailscaleLowersAndPlans)
}

func testTailscaleLowersAndPlans(t *testing.T, name string) {
	dir := initTemplate(t, name)
	p, o, err := load(dir, suite.Options{Engine: "tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engineFor("tailscale")
	if err != nil {
		t.Fatal(err)
	}
	low, err := e.Lower(p.Tailnet)
	if err != nil || low.Refused() {
		t.Fatalf("lowering the template on tailscale: %v %v", err, low.Err())
	}
	if _, _, err := plan(p, e.Capabilities(), low, o); err != nil {
		t.Fatalf("planning the template on tailscale: %v", err)
	}
}

// The wide-open template is startup with another policy and other tests,
// so that the two templates' results compare path by path. Both engines
// carry its policy whole, and can check every path.
func TestWideOpenIsStartupWithAnAllowAllPolicy(t *testing.T) {
	startup, _, err := load(initProject(t), suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := initTemplate(t, "wide-open")
	for _, eng := range []string{"headscale", "tailscale"} {
		t.Run(eng, func(t *testing.T) {
			p, o, err := load(dir, suite.Options{Engine: eng})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.Lab, startup.Lab) {
				t.Errorf("lab.yaml = %+v, want startup's %+v", p.Lab, startup.Lab)
			}
			if !reflect.DeepEqual(p.Tailnet.Devices, startup.Tailnet.Devices) {
				t.Errorf("devices = %+v, want startup's %+v", p.Tailnet.Devices, startup.Tailnet.Devices)
			}
			if !reflect.DeepEqual(p.Tailnet.Users, startup.Tailnet.Users) {
				t.Errorf("users = %+v, want startup's %+v", p.Tailnet.Users, startup.Tailnet.Users)
			}

			pol := p.Tailnet.Policy.Policy
			all := []string{"*"}
			if want := []policy.Grant{{Src: all, Dst: all, IP: all}}; !reflect.DeepEqual(pol.Grants, want) || len(pol.ACLs) != 0 {
				t.Errorf("grants %+v and ACLs %+v, want only %+v", pol.Grants, pol.ACLs, want)
			}

			e, err := engineFor(eng)
			if err != nil {
				t.Fatal(err)
			}
			low, err := e.Lower(p.Tailnet)
			if err != nil || low.Refused() || len(low.Changes) != 0 {
				t.Fatalf("lowering: %v, refusals %v, changes %+v", err, low.Err(), low.Changes)
			}
			planned, warnings, err := plan(p, e.Capabilities(), low, o)
			if err != nil || len(warnings) != 0 {
				t.Fatalf("planning: %v, warnings %q", err, warnings)
			}
			for _, pt := range planned {
				for _, pair := range pt.Pairs {
					if n := pair.Needs; len(n.Refused) != 0 {
						t.Errorf("%s, %s to %s: %+v", pt.Name, pair.From, pair.To, n)
					}
				}
			}
			m := suite.BuildMatrix(p, e.Capabilities(), low, o)
			if len(m.Cells) != 9 || m.Skipped != "" {
				t.Errorf("%d cells, skipped %q, want 9", len(m.Cells), m.Skipped)
			}
			for _, c := range m.Cells {
				if len(c.Needs.Refused) != 0 {
					t.Errorf("%s to %s:%d: %+v", c.From, c.To, c.Port, c.Needs)
				}
			}
		})
	}
}

// A template nobody can find by name is as good as missing.
func TestInitNamesEveryTemplate(t *testing.T) {
	_, help, _ := runCmd(t, "help")
	code, _, initHelp := runCmd(t, "init", "-h")
	if code != exitOK {
		t.Errorf("init -h: exit %d", code)
	}
	code, _, unknown := runCmd(t, "init", "--template", "nope", t.TempDir())
	if code != exitCouldNotRun {
		t.Errorf("init with an unknown template: exit %d, want %d", code, exitCouldNotRun)
	}
	if len(templates.Names()) < 2 {
		t.Errorf("templates = %q, want startup and wide-open", templates.Names())
	}
	for _, name := range templates.Names() {
		for what, text := range map[string]string{"help": help, "init -h": initHelp, "the unknown template error": unknown} {
			if !strings.Contains(text, name) {
				t.Errorf("%s doesn't name the %s template:\n%s", what, name, text)
			}
		}
	}
}

func TestTailscaleNeedsOrgCredentials(t *testing.T) {
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	if _, err := tailscaleCredentials(); err == nil || !strings.Contains(err.Error(), "TAILSCALE_OAUTH_CLIENT_ID") || !strings.Contains(err.Error(), "TAILSCALE_OAUTH_CLIENT_SECRET") {
		t.Errorf("tailscaleCredentials without env = %v", err)
	}
	dir := initProject(t)
	code, _, errOut := runCmd(t, "test", "--dir", dir, "--engine", "tailscale")
	if code != exitCouldNotRun || !strings.Contains(errOut, "TAILSCALE_OAUTH_CLIENT_ID") {
		t.Errorf("test --engine tailscale without credentials: exit %d, %q", code, errOut)
	}
}

func TestInitNeverOverwrites(t *testing.T) {
	dir := initProject(t)
	pol := filepath.Join(dir, "policy.hujson")
	if err := os.WriteFile(pol, []byte("// mine\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "lab.yaml")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCmd(t, "init", dir)
	if code != exitCouldNotRun || !strings.Contains(errOut, "already exists") {
		t.Errorf("init over a project: exit %d, %q", code, errOut)
	}
	if b, _ := os.ReadFile(pol); string(b) != "// mine\n{}\n" {
		t.Error("init overwrote policy.hujson")
	}
	if _, err := os.Stat(filepath.Join(dir, "lab.yaml")); err == nil {
		t.Error("init wrote lab.yaml into a folder it refused")
	}
}

func TestInitRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "--template", "nope", dir},
		{"init", "a", "b"},
		{"init", "--nix", filepath.Join(dir, "x")}, // a test binary isn't a release
	} {
		if code, _, _ := runCmd(t, args...); code != exitCouldNotRun {
			t.Errorf("%q: exit %d, want %d", args, code, exitCouldNotRun)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "x")); err == nil {
		t.Error("a refused --nix init still wrote the project")
	}
}

func TestFlakePinsTheRelease(t *testing.T) {
	b, err := flakeFor("v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"github:bulkhead-labs/tailsuite/v1.2.3"`) || !strings.Contains(string(b), "pkgs.opentofu") {
		t.Errorf("flake = %s", b)
	}
	for _, v := range []string{"devel", "v0.0.0-20261026120000-abcdef123456", "v1.2", "1.2.3"} {
		if _, err := flakeFor(v); err == nil {
			t.Errorf("flakeFor(%q) pinned a version that isn't a release", v)
		}
	}
}

func TestCapabilities(t *testing.T) {
	code, out, _ := runCmd(t, "capabilities")
	if code != 0 || !strings.Contains(out, "headscale (headscale ") || !strings.Contains(out, "tailscale (tailscale ") || !strings.Contains(out, "grants-acls") {
		t.Errorf("capabilities: exit %d, %q", code, out)
	}
	code, out, _ = runCmd(t, "capabilities", "--json")
	var ms []matrix
	if code != 0 || json.Unmarshal([]byte(out), &ms) != nil || len(ms) != 2 || len(ms[0].Capabilities) == 0 || len(ms[1].Capabilities) == 0 {
		t.Errorf("capabilities --json: exit %d, %q", code, out)
	}
}

// Everything wrong with the project, the flags or the selection is exit 3,
// before any lab is touched (0015).
func TestTestCouldNotRun(t *testing.T) {
	// Never let real credentials turn the nightly profile's missing-creds
	// case below into a real Tailscale lab.
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	dir := initProject(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"test", "--dir", t.TempDir()}, "policy.hujson"},
		{[]string{"test", "--dir", dir, "--only", "no-such-label"}, `only "no-such-label" matches no test`},
		{[]string{"test", "--dir", dir, "--run", "no such test"}, "matches no test name"},
		{[]string{"test", "--dir", dir, "--run", "("}, "--run"},
		{[]string{"test", "--dir", dir, "--profile", "nope"}, `no profile "nope"`},
		{[]string{"test", "--dir", dir, "--profile", "nightly"}, "TAILSCALE_OAUTH_CLIENT_ID"},
		{[]string{"test", "--dir", dir, "--engine", "netbird"}, `no engine "netbird"`},
		{[]string{"test", "--dir", dir, "extra"}, "unexpected argument"},
		{[]string{"test", "--no-such-flag"}, "no-such-flag"},
	} {
		code, out, errOut := runCmd(t, tc.args...)
		if code != exitCouldNotRun || !strings.Contains(errOut, tc.want) {
			t.Errorf("%q: exit %d, stderr %q, want %d and %q", tc.args, code, errOut, exitCouldNotRun, tc.want)
		}
		if out != "" {
			t.Errorf("%q printed results: %q", tc.args, out)
		}
	}
}

// Outside a project, up, test and down say there's no project in that
// folder, name it, and say what to do; a missing policy.hujson or lab.yaml
// still names the missing file.
func TestNoProjectInFolder(t *testing.T) {
	empty := t.TempDir()
	abs, err := filepath.Abs(empty)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, args []string) {
		t.Helper()
		code, out, errOut := runCmd(t, args...)
		if code != exitCouldNotRun {
			t.Errorf("%q: exit %d, want %d", args, code, exitCouldNotRun)
		}
		for _, want := range []string{"no tailsuite project", abs, "cd to the project", "--dir", "tailsuite init"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("%q: stderr %q, want %q", args, errOut, want)
			}
		}
		if out != "" {
			t.Errorf("%q printed %q", args, out)
		}
	}
	for _, cmd := range []string{"up", "test", "down"} {
		t.Run(cmd+" --dir", func(t *testing.T) { check(t, []string{cmd, "--dir", empty}) })
	}
	// The current folder, as when run from the wrong checkout.
	t.Chdir(empty)
	for _, cmd := range []string{"up", "test", "down"} {
		t.Run(cmd+" here", func(t *testing.T) { check(t, []string{cmd}) })
	}
	// A mistyped --dir names the folder it looked in.
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	for _, cmd := range []string{"up", "test", "down"} {
		code, _, errOut := runCmd(t, cmd, "--dir", missing)
		if code != exitCouldNotRun || !strings.Contains(errOut, "no tailsuite project") || !strings.Contains(errOut, missing) {
			t.Errorf("%s --dir missing: exit %d, %q", cmd, code, errOut)
		}
	}
}

func TestProjectMissingOneFile(t *testing.T) {
	for _, missing := range []string{project.PolicyFile, project.LabFile} {
		for _, cmd := range []string{"up", "test", "down"} {
			t.Run(cmd+"/"+missing, func(t *testing.T) {
				dir := initProject(t)
				if err := os.Remove(filepath.Join(dir, missing)); err != nil {
					t.Fatal(err)
				}
				code, out, errOut := runCmd(t, cmd, "--dir", dir)
				if code != exitCouldNotRun || !strings.Contains(errOut, missing) {
					t.Errorf("%s: exit %d, stderr %q, want %d and %s", cmd, code, errOut, exitCouldNotRun, missing)
				}
				if strings.Contains(errOut, "no tailsuite project") {
					t.Errorf("%s called a partial project no project: %q", cmd, errOut)
				}
				if out != "" {
					t.Errorf("%s printed %q", cmd, out)
				}
			})
		}
	}
}

func TestUpRefusesWithoutTheAgent(t *testing.T) {
	if len(agentbin.Embedded()) > 0 {
		t.Skip("this build carries the node agent")
	}
	dir := initProject(t)
	code, _, errOut := runCmd(t, "up", "--dir", dir)
	if code != exitCouldNotRun || !strings.Contains(errOut, agentbin.ErrNotEmbedded.Error()) {
		t.Errorf("up without the agent: exit %d, %q", code, errOut)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("up left a lab state without starting a lab")
	}
}

func TestLabState(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := readState(dir); ok || err != nil {
		t.Fatalf("no state: %v %v", ok, err)
	}
	want := labState{Run: "0123abcd", Dir: dir, Engine: "headscale", Build: buildOf([]byte("agent")), Devices: []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"}, {Name: "db", Tags: []string{"tag:db"}}}, Warning: "nodes can reach the host gateway"}
	if err := writeState(dir, want); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(statePath(dir))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	got, ok, err := readState(dir)
	if !ok || err != nil || !reflect.DeepEqual(got, labState{Version: labStateVersion, Run: want.Run, Dir: want.Dir, Engine: want.Engine, Build: want.Build, Devices: want.Devices, Warning: want.Warning}) {
		t.Errorf("readState = %+v %v %v", got, ok, err)
	}
	for _, bad := range []string{"{", `{"version": 9, "run": "0123abcd"}`, `{"version": 1, "run": "../x"}`} {
		if err := os.WriteFile(statePath(dir), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readState(dir); err == nil {
			t.Errorf("readState(%q) accepted it", bad)
		}
	}
	// Only the run a state names may remove it: another up may have
	// written its own since.
	if err := writeState(dir, want); err != nil {
		t.Fatal(err)
	}
	if err := removeState(dir, "fedc4321"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := readState(dir); !ok {
		t.Error("another run's removeState removed the state")
	}
	if err := removeState(dir, want.Run); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("its own run's removeState left the state")
	}
	if err := removeState(dir, want.Run); err != nil {
		t.Errorf("removing no state: %v", err)
	}
}

// report's exit code is the run's (0015), unless nobody could see the
// results.
func TestReportExitCodes(t *testing.T) {
	for _, exit := range []int{0, 1, 2} {
		r := &runner.Run{Engine: "headscale", Exit: exit}
		var out, errOut bytes.Buffer
		if got := report(r, t.TempDir(), false, "", "", &out, &errOut); got != exit {
			t.Errorf("report of a run with exit %d = %d", exit, got)
		}
	}
	dir := t.TempDir()
	r := &runner.Run{Engine: "headscale", Exit: 0, Summary: runner.Summary{Pass: 1}}
	var errOut bytes.Buffer
	if got := report(r, dir, false, "", "", brokenWriter{}, &errOut); got != exitCouldNotRun {
		t.Errorf("report to a broken stdout = %d, want %d", got, exitCouldNotRun)
	}
	var out bytes.Buffer
	if got := report(r, dir, true, filepath.Join(dir, "no", "such", "dir", "junit.xml"), "", &out, &errOut); got != exitCouldNotRun {
		t.Errorf("report with an unwritable --junit = %d, want %d", got, exitCouldNotRun)
	}
	var back runner.Run
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || back.Summary.Pass != 1 || back.Exit != exitCouldNotRun {
		t.Errorf("--json printed %q (%v): its exit must match the process's", out.String(), err)
	}
	r.Exit, r.Warnings = 0, nil
	junit := filepath.Join(dir, "junit.xml")
	if got := report(r, dir, false, junit, "", &out, &errOut); got != 0 {
		t.Errorf("report with --junit = %d", got)
	}
	if b, err := os.ReadFile(junit); err != nil || !bytes.Contains(b, []byte("<testsuites")) {
		t.Errorf("junit: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, stateDir, "results.json")); err != nil || !json.Valid(b) {
		t.Errorf("results.json: %v", err)
	}
	if got := report(r, dir, false, "", filepath.Join(dir, "no", "such", "dir", "page.md"), &out, &errOut); got != exitCouldNotRun {
		t.Errorf("report with an unwritable --markdown = %d, want %d", got, exitCouldNotRun)
	}
	r.Exit, r.Warnings = 0, nil
	page := filepath.Join(dir, "page.md")
	if got := report(r, dir, false, "", page, &out, &errOut); got != 0 {
		t.Errorf("report with --markdown = %d", got)
	}
	if b, err := os.ReadFile(page); err != nil || !bytes.HasPrefix(b, []byte("## tailsuite: the tests passed\n")) {
		t.Errorf("--markdown wrote %q, %v", b, err)
	}
}

func TestLabelsFlag(t *testing.T) {
	var l labels
	for _, v := range []string{"a", "b, c", ""} {
		if err := l.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if l.String() != "a,b,c" {
		t.Errorf("labels = %q", l.String())
	}
}

func TestEngines(t *testing.T) {
	for _, e := range []string{"headscale", "tailscale"} {
		if err := checkEngine(e); err != nil {
			t.Errorf("checkEngine(%q): %v", e, err)
		}
	}
	for _, e := range []string{"", "netbird"} {
		if err := checkEngine(e); err == nil {
			t.Errorf("checkEngine(%q) accepted it", e)
		} else if !strings.Contains(err.Error(), "headscale") || !strings.Contains(err.Error(), "tailscale") {
			t.Errorf("unknown engine error doesn't list both: %v", err)
		}
	}
}

func TestSamePlan(t *testing.T) {
	a := []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"}, {Name: "server", Tags: []string{"tag:prod"}}}
	if !samePlan(a, []engine.PlanDevice{{Name: "laptop", User: "alice@example.com"}, {Name: "server", Tags: []string{"tag:prod"}}}) {
		t.Error("the same plan differs")
	}
	for name, b := range map[string][]engine.PlanDevice{
		"a tag changed":    {{Name: "laptop", User: "alice@example.com"}, {Name: "server", Tags: []string{"tag:admin"}}},
		"a tag added":      {{Name: "laptop", User: "alice@example.com"}, {Name: "server", Tags: []string{"tag:prod", "tag:admin"}}},
		"tagged to a user": {{Name: "laptop", User: "alice@example.com"}, {Name: "server", User: "bob@example.com"}},
		"a user changed":   {{Name: "laptop", User: "bob@example.com"}, {Name: "server", Tags: []string{"tag:prod"}}},
		"a device less":    {{Name: "laptop", User: "alice@example.com"}},
		"a pin added":      {{Name: "laptop", User: "alice@example.com", IPv4: "100.64.0.9"}, {Name: "server", Tags: []string{"tag:prod"}}},
		"an SSH server":    {{Name: "laptop", User: "alice@example.com"}, {Name: "server", Tags: []string{"tag:prod"}, SSH: true}},
	} {
		if samePlan(a, b) {
			t.Errorf("%s: samePlan says the lab still matches", name)
		}
	}

	// A LAN, a machine, an address or an advertised route is what the lab came up
	// with. Which routes are on isn't, nor what a machine listens on.
	dir := officeProject(t, nil)
	up := savedPlan(t, dir)
	for name, c := range map[string]struct {
		file, old, with string
		same            bool
	}{
		"another listener on a machine": {project.LabFile, "{ tcp: 445 }", "{ tcp: 446 }", true},
		"a route turned off":            {project.TFVarsFile, `routes = ["10.20.0.0/24"]`, `routes = []`, true},
		"another advertised route":      {project.LabFile, "routes: [10.20.0.0/24]", "routes: [10.20.0.0/23]", false},
		"one more advertised route":     {project.LabFile, "routes: [10.30.0.0/16]", "routes: [10.30.0.0/16, 10.31.0.0/16]", false},
		"another range":                 {project.LabFile, "range: 10.30.4.0/24", "range: 10.30.0.0/21", false},
		"another address of a machine":  {project.LabFile, "ip: 10.20.0.40", "ip: 10.20.0.41", false},
		"another name of a machine":     {project.LabFile, "nas:", "backup:", false},
		"another name of a LAN":         {project.LabFile, "  depot:", "  yard:", false},
		"a machine less":                {project.LabFile, "      nas: { ip: 10.20.0.40, listen: [{ tcp: 445 }] }\n", "", false},
	} {
		path := filepath.Join(dir, c.file)
		was, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rewrite(t, path, c.old, c.with)
		now := savedPlan(t, dir)
		if got := samePlan(up.Devices, now.Devices) && sameLANs(up.LANs, now.LANs); got != c.same {
			t.Errorf("%s: the lab still matches: %v, want %v", name, got, c.same)
		}
		if err := os.WriteFile(path, was, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	moved := savedPlan(t, dir)
	moved.LANs[0].Router = "server"
	if sameLANs(up.LANs, moved.LANs) {
		t.Error("another router: the lab still matches")
	}
}

// savedPlan is the plan of a project on headscale, as the lab's state keeps it.
func savedPlan(t *testing.T, dir string) engine.LabPlan {
	t.Helper()
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planFor(headscale.New(headscale.Config{}), p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(labState{Devices: plan.Devices, LANs: plan.LANs})
	if err != nil {
		t.Fatal(err)
	}
	var st labState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return engine.LabPlan{Devices: st.Devices, LANs: st.LANs}
}

func TestInitKeepsAnExistingGitignore(t *testing.T) {
	dir := t.TempDir()
	gi := filepath.Join(dir, ".gitignore")
	if err := os.WriteFile(gi, []byte("node_modules/"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "init", dir); code != 0 {
		t.Fatalf("init into a repo with a .gitignore: exit %d: %s", code, errOut)
	}
	if b, _ := os.ReadFile(gi); string(b) != "node_modules/\n/.tailsuite/\n" {
		t.Errorf(".gitignore = %q", b)
	}
}

// onUpsLab refuses a lab that isn't this project's, or doesn't match it,
// before it touches Docker.
func TestUpsLabRefusals(t *testing.T) {
	dir := initProject(t)
	p, o, err := load(dir, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	plan := engine.PlanEveryDevice(p.Tailnet)
	abs, _ := projectDir(dir)
	good := labState{Run: "0123abcd", Dir: abs, Engine: "headscale", Devices: plan.Devices}
	changed := slices.Clone(plan.Devices)
	changed[0].Tags = append(slices.Clone(changed[0].Tags), "tag:extra")
	for name, tc := range map[string]struct {
		st   labState
		want string
	}{
		"another folder's": {labState{Run: good.Run, Dir: "/elsewhere", Engine: good.Engine, Devices: good.Devices}, "holds the lab state of /elsewhere"},
		"another engine":   {labState{Run: good.Run, Dir: abs, Engine: "tailscale", Devices: good.Devices}, "runs tailscale"},
		"a changed device": {labState{Run: good.Run, Dir: abs, Engine: good.Engine, Devices: changed}, "changed a device"},
	} {
		_, err := onUpsLab(context.Background(), dir, tc.st, plan, engine.Lowering{}, nil, runner.Config{Options: o})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestUpsLabTailscalePolicyHashRefusal(t *testing.T) {
	dir := initProject(t)
	p, o, err := load(dir, suite.Options{Engine: "tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engineFor("tailscale")
	if err != nil {
		t.Fatal(err)
	}
	low, err := e.Lower(p.Tailnet)
	if err != nil || low.Refused() {
		t.Fatalf("tailscale lowering: %v %v", err, low.Err())
	}
	plan := engine.PlanEveryDevice(p.Tailnet)
	abs, _ := projectDir(dir)
	good := labState{Run: "0123abcd", Dir: abs, Engine: "tailscale", Devices: plan.Devices, Marker: 41000, Policy: policyHash(low.Policy)}
	cfg := runner.Config{Engine: "tailscale", Options: o}
	for name, st := range map[string]labState{
		"no marker":      func() labState { s := good; s.Marker = 0; return s }(),
		"no policy hash": func() labState { s := good; s.Policy = ""; return s }(),
		"another policy": func() labState { s := good; s.Policy = "different"; return s }(),
	} {
		_, err := onUpsLab(context.Background(), dir, st, plan, low, nil, cfg)
		if err == nil || !strings.Contains(err.Error(), "started with another policy") || !strings.Contains(err.Error(), "tailsuite down, then tailsuite up") {
			t.Errorf("%s: %v, want the Tailscale policy-hash refusal", name, err)
		}
	}
}

// A lab on Tailscale can't be told which routes are on once it's up, so a tofu/ that
// lists others needs a new one. On headscale, the next test turns them on and off.
func TestUpsLabWithOtherRoutesOn(t *testing.T) {
	prefixes := func(ss ...string) (out []netip.Prefix) {
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	advertised := prefixes("10.20.0.0/24", "10.20.0.0/25", "fd00:20::/64")
	device := func(on ...string) []engine.PlanDevice {
		return []engine.PlanDevice{{Name: "laptop"}, {Name: "office-router", Routes: model.Routes{Advertised: advertised, Enabled: prefixes(on...)}}}
	}
	up := device("10.20.0.0/24", "10.20.0.0/25")
	low := engine.Lowering{Policy: []byte("{}")}
	for name, c := range map[string]struct {
		now  []engine.PlanDevice
		same bool
	}{
		"the same":                       {up, true},
		"in another order":               {device("10.20.0.0/25", "10.20.0.0/24"), true},
		"and an IPv6 one":                {device("10.20.0.0/24", "10.20.0.0/25", "fd00:20::/64"), true},
		"and one that nobody advertises": {device("10.20.0.0/24", "10.20.0.0/25", "10.9.0.0/24"), true},
		"one fewer":                      {device("10.20.0.0/24"), false},
		"none":                           {device(), false},
	} {
		if got := sameRoutesOn(c.now, up); got != c.same {
			t.Errorf("%s: the same routes are on: %v", name, got)
		}
		if c.same {
			continue
		}
		dir := t.TempDir()
		abs, err := projectDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		st := labState{Run: "0123abcd", Dir: abs, Engine: "tailscale", Devices: up, Marker: 41000, Policy: policyHash(low.Policy)}
		_, err = onUpsLab(t.Context(), dir, st, engine.LabPlan{Devices: c.now}, low, nil, runner.Config{Engine: "tailscale", Options: suite.Options{Engine: "tailscale"}})
		if err == nil || !strings.Contains(err.Error(), "started with other routes on; its credentials aren't on disk") || !strings.Contains(err.Error(), "tailsuite down, then tailsuite up") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLeftoverHint(t *testing.T) {
	h := leftoverHint("headscale", "0123abcd", true)
	if !strings.Contains(h, "tailsuite down --run 0123abcd") || strings.Contains(h, "cleanup") {
		t.Errorf("headscale hint = %q", h)
	}
	h = leftoverHint("tailscale", "0123abcd", false)
	for _, want := range []string{"tailsuite down", "tailsuite-cleanup", "cleanup age"} {
		if !strings.Contains(h, want) {
			t.Errorf("tailscale hint = %q, want %q", h, want)
		}
	}
}

func TestUpDefaults(t *testing.T) {
	for _, tc := range []struct {
		args          []string
		lab           project.Up
		detach, clean bool
	}{
		{nil, project.Up{}, false, false},
		{nil, project.Up{Detach: true, Clean: true}, true, true},
		{[]string{"--detach"}, project.Up{}, true, false},
		{[]string{"--detach=false"}, project.Up{Detach: true, Clean: true}, false, true},
		{[]string{"--clean=false", "--detach"}, project.Up{Clean: true}, true, false},
	} {
		fs := flag.NewFlagSet("up", flag.ContinueOnError)
		d := fs.Bool("detach", false, "")
		c := fs.Bool("clean", false, "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		if gd, gc := upDefaults(fs, *d, *c, tc.lab); gd != tc.detach || gc != tc.clean {
			t.Errorf("%q with lab.yaml %+v: detach %v clean %v, want %v %v", tc.args, tc.lab, gd, gc, tc.detach, tc.clean)
		}
	}
}

func TestProjectDirResolvesSymlinks(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	a, err := projectDir(real)
	if err != nil {
		t.Fatal(err)
	}
	b, err := projectDir(link)
	if err != nil {
		t.Fatal(err)
	}
	if a != b || projectID(a) != projectID(b) {
		t.Errorf("projectDir(%s) = %s, projectDir(%s) = %s: one folder, two names", real, a, link, b)
	}
}

func TestProjectID(t *testing.T) {
	a, b := projectID("/home/u/my-tailnet"), projectID("/home/u/other")
	if a == b || len(a) != 16 || a != projectID("/home/u/my-tailnet") || strings.Contains(a, "/") {
		t.Errorf("projectID: %q %q", a, b)
	}
}

func TestDownAllAndRunTogether(t *testing.T) {
	if code, _, errOut := runCmd(t, "down", "--all", "--run", "0123abcd"); code != exitCouldNotRun || !strings.Contains(errOut, "together") {
		t.Errorf("down --all --run: exit %d, %q", code, errOut)
	}
}

func TestUpgradeTofu(t *testing.T) {
	dir := initProject(t)
	mod := filepath.Join(dir, "tofu", tofu.ModuleFile)
	lock := filepath.Join(dir, "tofu", tofu.LockFile)
	vals := filepath.Join(dir, "tofu", tofu.ValuesFile)
	before, _ := os.ReadFile(vals)
	// init writes the module but not the shipped lock; upgrade writes both.
	if code, out, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
		t.Fatalf("upgrade on a fresh project: exit %d, %q %q", code, out, errOut)
	}
	if b, err := os.ReadFile(lock); err != nil || !bytes.Equal(b, tofu.Current().Lock) {
		t.Errorf("upgrade didn't write the shipped lock file: %v", err)
	}
	if code, out, _ := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 || !strings.Contains(out, "already this release's") {
		t.Errorf("upgrade on a current module and lock: exit %d, %q", code, out)
	}
	// A stale lock is replaced even when the module is already current.
	if err := os.WriteFile(lock, []byte("# stale lock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
		t.Fatalf("upgrade over a stale lock: exit %d, %q", code, errOut)
	}
	if b, _ := os.ReadFile(lock); !bytes.Equal(b, tofu.Current().Lock) {
		t.Error("upgrade didn't replace a stale lock")
	}
	if err := os.WriteFile(mod, append(tofu.Current().Module, "\n# mine\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte("# stale lock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "--force") {
		t.Errorf("upgrade over an edited module: exit %d, %q", code, errOut)
	}
	if b, _ := os.ReadFile(lock); !bytes.Equal(b, []byte("# stale lock\n")) {
		t.Error("a refused upgrade changed the lock file")
	}
	if code, _, _ := runCmd(t, "upgrade", "tofu", "--dir", dir, "--force"); code != 0 {
		t.Errorf("upgrade --force: exit %d", code)
	}
	if b, _ := os.ReadFile(mod); !bytes.Equal(b, tofu.Current().Module) {
		t.Error("upgrade --force didn't write this release's module")
	}
	if b, _ := os.ReadFile(lock); !bytes.Equal(b, tofu.Current().Lock) {
		t.Error("upgrade --force didn't write this release's lock")
	}
	if err := os.Remove(mod); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
		t.Errorf("upgrade with no module or lock: exit %d", code)
	}
	if b, err := os.ReadFile(lock); err != nil || !bytes.Equal(b, tofu.Current().Lock) {
		t.Errorf("upgrade with no lock didn't write the shipped lock: %v", err)
	}
	if after, _ := os.ReadFile(vals); !bytes.Equal(before, after) {
		t.Error("upgrade changed tailnet.auto.tfvars")
	}
	if code, _, _ := runCmd(t, "upgrade"); code != exitCouldNotRun {
		t.Errorf("upgrade with nothing named: exit %d", code)
	}
	empty := t.TempDir()
	if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", empty); code != exitCouldNotRun || !strings.Contains(errOut, "isn't a tailsuite project") {
		t.Errorf("upgrade outside a project: exit %d, %q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(empty, "tofu")); err == nil {
		t.Error("upgrade outside a project wrote tofu/")
	}
}

// A project whose tofu/ applies more than tailsuite's module is refused,
// before any lab is touched: up couldn't run, and test proves nothing.
func TestAProjectThatAppliesMoreIsRefused(t *testing.T) {
	dir := initProject(t)
	extra := filepath.Join(dir, "tofu", "extra.tf")
	if err := os.WriteFile(extra, []byte(`resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCmd(t, "test", "--dir", dir, "--json")
	if code != 2 {
		t.Fatalf("test: exit %d, want 2 (nothing proven)\n%s", code, errOut)
	}
	var r runner.Run
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Summary.Pass+r.Summary.Fail+r.Summary.Unknown != 0 || r.Summary.Refused == 0 {
		t.Errorf("summary %+v: everything run must be REFUSED", r.Summary)
	}
	for _, tr := range r.Tests {
		if tr.Skipped == "" && (tr.Result != runner.Refused || !strings.Contains(tr.Reason, "resource block")) {
			t.Errorf("%s: %s %q", tr.Name, tr.Result, tr.Reason)
		}
	}
	// So is every cell of the matrix, whatever the engine could have done.
	if r.Matrix == nil || r.Matrix.Summary == nil || *r.Matrix.Summary != (runner.MatrixSummary{Refused: 9}) {
		t.Errorf("matrix %+v: every cell must be REFUSED", r.Matrix)
	} else {
		for _, c := range r.Matrix.Cells {
			if c.State != runner.CellRefused || c.Cause != "tofu" || !strings.Contains(c.Reason, "resource block") {
				t.Errorf("%s to %s:%d: %+v", c.From, c.To, c.Port, c)
			}
		}
	}
	if code, out, _ := runCmd(t, "test", "--dir", dir, "--run", "engineers"); code != 2 || !strings.Contains(out, "\nOpen paths weren't checked in this run (--run engineers).\n") || !strings.Contains(out, "no test was proven") {
		t.Errorf("test --run on a refused project: exit %d\n%s", code, out)
	}
	if strings.Contains(errOut, "starting one") {
		t.Error("test started a lab for a refused project")
	}
	if code, _, errOut := runCmd(t, "up", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "resource block") {
		t.Errorf("up: exit %d, %q", code, errOut)
	}
}

func TestWarnHostGateway(t *testing.T) {
	var out bytes.Buffer
	warnHostGateway("", &out)
	if out.Len() != 0 {
		t.Errorf("no gap printed %q", out.String())
	}
	warnHostGateway("nodes can reach the host gateway", &out)
	if got, want := out.String(), "tailsuite: warning: nodes can reach the host gateway\n"; got != want {
		t.Errorf("warning = %q, want %q", got, want)
	}
}

// A lab this process starts warns on stderr; a detached holder doesn't, so
// the warning doesn't land in the holder log copied to up --detach's stdout.
func TestWarnLabStart(t *testing.T) {
	const warning = "nodes can reach the host gateway"
	var out bytes.Buffer
	warnLabStart(warning, false, &out)
	if got, want := out.String(), "tailsuite: warning: "+warning+"\n"; got != want {
		t.Errorf("up's warning = %q, want %q", got, want)
	}
	out.Reset()
	warnLabStart(warning, true, &out)
	if out.Len() != 0 {
		t.Errorf("detached holder printed %q; its parent prints the warning on stderr", out.String())
	}
}

// A detaching up prints the holder's warning on its own stderr, once, and
// ignores a state left by a different holder.
func TestWarnHolderGap(t *testing.T) {
	const token = "0a1b2c3d"
	const warning = "nodes can reach the host gateway"
	st := labState{Token: token, Warning: warning}
	var out bytes.Buffer
	warned := false
	warnHolderGap(st, token, &warned, &out)
	warnHolderGap(st, token, &warned, &out)
	if got, want := out.String(), "tailsuite: warning: "+warning+"\n"; got != want {
		t.Errorf("detached up warning = %q, want %q", got, want)
	}

	warned = false
	out.Reset()
	warnHolderGap(labState{Token: "ffffffff", Warning: warning}, token, &warned, &out)
	if out.Len() != 0 || warned {
		t.Errorf("another holder's warning: %q, warned %v", out.String(), warned)
	}
}

// A port in no form Tailscale's docs give stops up, test and diff with how to
// write it, on either engine, before a lab is started or a test has a result
// (0055). headscale itself takes this one, and opens both ports.
func TestAPortNoFormIsGivenForStopsTheRun(t *testing.T) {
	refused := func(what string, code int, out, errOut string) {
		t.Helper()
		if code != exitCouldNotRun || out != "" {
			t.Errorf("%s: exit %d, want %d and no result\n%s", what, code, exitCouldNotRun, out)
		}
		for _, want := range []string{"REFUSED on ", `"tcp:80,443"`, "give each port or range an entry of its own", "(at /grants/0/ip/0)"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s doesn't say %q:\n%s", what, want, errOut)
			}
		}
		if strings.Contains(errOut, "starting one") {
			t.Errorf("%s started a lab:\n%s", what, errOut)
		}
	}
	dir := committed(t, "wide-open", nil)
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"ip": ["*"]`, `"ip": ["tcp:80,443"]`)
	for _, engine := range []string{"headscale", "tailscale"} {
		code, out, errOut := runCmd(t, "test", "--dir", dir, "--engine", engine)
		refused("test on "+engine, code, out, errOut)
		// up gets there only in a build with the node agent in it.
		if len(agentbin.Embedded()) > 0 {
			// Were it not refused, up would hold its lab until it's stopped.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			var o, e bytes.Buffer
			code = run(ctx, []string{"up", "--dir", dir, "--engine", engine}, &o, &e)
			cancel()
			refused("up on "+engine, code, o.String(), e.String())
		}
	}
	f := &fakeLabs{t: t}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD")
	refused("diff", code, out, errOut)
	commitAll(t, dir)
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"tcp:80,443"`, `"tcp:80", "tcp:443"`)
	code, out, errOut = f.diff(t.Context(), dir, "--base", "HEAD")
	refused("diff, against a version with one", code, out, errOut)
	if len(f.ran) != 0 {
		t.Errorf("diff ran %d labs", len(f.ran))
	}
}
