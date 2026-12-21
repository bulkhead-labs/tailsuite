package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/ui"
)

func TestRunOnHeldRefusesMissingOrOtherState(t *testing.T) {
	dir := initProject(t)
	p, o, err := load(dir, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// No state: gone, without touching Docker or leaving state behind.
	_, err = runOnHeld(context.Background(), dir, "0123abcd", p, o, engine.Lowering{}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "the lab this page shows (run 0123abcd) is gone") {
		t.Errorf("no state: %v", err)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("runOnHeld left a lab state")
	}
	// State naming another run: gone, and the state stays as it was.
	abs, _ := projectDir(dir)
	if err := writeState(dir, labState{Run: "fedc4321", Dir: abs, Engine: "headscale"}); err != nil {
		t.Fatal(err)
	}
	_, err = runOnHeld(context.Background(), dir, "0123abcd", p, o, engine.Lowering{}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "the lab this page shows (run 0123abcd) is gone") {
		t.Errorf("other state: %v", err)
	}
	if st, ok, _ := readState(dir); !ok || st.Run != "fedc4321" {
		t.Errorf("state after refusal = %+v %v, want it left alone", st, ok)
	}
}

func TestRunFromPageRefusedTofuSavesAllRefused(t *testing.T) {
	dir := initProject(t)
	extra := filepath.Join(dir, "tofu", "extra.tf")
	if err := os.WriteFile(extra, []byte(`resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned) (*runner.Run, error) {
		called = true
		return nil, nil
	}
	v, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("a refused tofu/ still reached the lab")
	}
	if v == nil || len(v.Profiles) == 0 || v.Profiles[0].Name != "default" || !v.Profiles[0].Runnable {
		t.Errorf("view profiles = %+v", v)
	}
	if r == nil || r.Exit != 2 || r.Summary.Refused == 0 || r.Summary.Pass+r.Summary.Fail+r.Summary.Unknown != 0 {
		t.Fatalf("run = %+v", r)
	}
	for _, tr := range r.Tests {
		if tr.Skipped == "" && (tr.Result != runner.Refused || tr.Cause != "tofu") {
			t.Errorf("%s: %s cause %q", tr.Name, tr.Result, tr.Cause)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, stateDir, "results.json"))
	if err != nil {
		t.Fatalf("results file: %v", err)
	}
	var saved runner.Run
	if err := json.Unmarshal(b, &saved); err != nil || saved.Exit != r.Exit || saved.Summary != r.Summary {
		t.Errorf("saved results = %+v (%v), want exit %d summary %+v", saved, err, r.Exit, r.Summary)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("a page run left a lab state")
	}
}

func TestRunFromPageBrokenSuiteLeavesResultsAlone(t *testing.T) {
	dir := initProject(t)
	if err := os.MkdirAll(filepath.Join(dir, stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte(`{"version":"keep"}`)
	results := filepath.Join(dir, stateDir, "results.json")
	if err := os.WriteFile(results, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := "version: 1\ntests:\n  - {name: bad, from: nobody, to: db, port: 1, expect: allow}\n"
	if err := os.WriteFile(filepath.Join(dir, "tests", "bad.yaml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned) (*runner.Run, error) {
		called = true
		return nil, nil
	}
	v, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err == nil {
		t.Fatal("a broken suite ran")
	}
	if called || v != nil || r != nil {
		t.Errorf("called %v, view %v, run %v", called, v, r)
	}
	if b, _ := os.ReadFile(results); string(b) != string(sentinel) {
		t.Errorf("results changed to %q", b)
	}
}

func TestRunFromPageUnknownProfileAndTestFailAsRuns(t *testing.T) {
	dir := initProject(t)
	if err := os.MkdirAll(filepath.Join(dir, stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte(`{"version":"keep"}`)
	results := filepath.Join(dir, stateDir, "results.json")
	if err := os.WriteFile(results, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned) (*runner.Run, error) {
		t.Error("an unknown profile or test reached the lab")
		return nil, nil
	}
	if _, _, err := runFromPage(context.Background(), dir, suite.Options{Profile: "nope"}, "headscale", on); err == nil || !strings.Contains(err.Error(), `no profile "nope"`) {
		t.Errorf("unknown profile: %v", err)
	}
	if _, _, err := runFromPage(context.Background(), dir, suite.Options{Test: "no such test"}, "headscale", on); err == nil || !strings.Contains(err.Error(), `test "no such test" matches no test`) {
		t.Errorf("unknown test: %v", err)
	}
	if b, _ := os.ReadFile(results); string(b) != string(sentinel) {
		t.Errorf("results changed to %q", b)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("a failed page run left a lab state")
	}
}

func TestRunFromPageSaveFailureFailsTheRun(t *testing.T) {
	dir := initProject(t)
	if err := os.WriteFile(filepath.Join(dir, stateDir), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned) (*runner.Run, error) {
		return &runner.Run{Engine: "headscale", Exit: 0}, nil
	}
	v, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err == nil || !strings.Contains(err.Error(), "saving the results") {
		t.Errorf("save failure: %v", err)
	}
	if v != nil || r == nil {
		t.Errorf("view %v run %v", v, r)
	}
}

func TestRunFromPageRebuildsViewFromEditedPolicy(t *testing.T) {
	dir := initProject(t)
	pol := filepath.Join(dir, "policy.hujson")
	b, err := os.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	const grant = "{\"src\": [\"group:eng\"], \"dst\": [\"tag:prod\"], \"ip\": [\"tcp:80\"]},"
	if !strings.Contains(string(b), grant) {
		t.Fatalf("the template policy has no %s", grant)
	}
	if err := os.WriteFile(pol, []byte(strings.Replace(string(b), grant, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned) (*runner.Run, error) {
		return &runner.Run{Engine: "headscale", Exit: 0}, nil
	}
	v, _, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Rules {
		if strings.Contains(r.Comment, "Engineers reach the web tier") {
			t.Errorf("the rebuilt view still has the removed rule: %+v", r)
		}
	}
	if len(v.Rules) != 2 {
		t.Errorf("rules after removing one grant = %d, want 2: %+v", len(v.Rules), v.Rules)
	}
	for _, p := range v.Paths {
		if p.From == "laptop" && p.To == "server" {
			t.Errorf("the rebuilt view still draws the removed path: %+v", p)
		}
	}
}

func TestProfilesForLab(t *testing.T) {
	dir := initProject(t)
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := profilesFor(p.Lab, "headscale")
	want := []struct {
		name, engine string
		runnable     bool
	}{
		{"default", "headscale", true},
		{"nightly", "tailscale", false},
		{"pr", "headscale", true},
	}
	if len(got) != len(want) {
		t.Fatalf("profiles = %+v", got)
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Engine != w.engine || got[i].Runnable != w.runnable {
			t.Errorf("profile %d = %+v, want %+v", i, got[i], w)
		}
	}
	if only := profilesFor(project.Lab{}, "headscale"); len(only) != 1 || only[0].Name != "default" || !only[0].Runnable || only[0].Engine != "headscale" {
		t.Errorf("empty lab profiles = %+v", only)
	}
	lab := project.Lab{Profiles: map[string]project.Profile{"webserver": {}, "nightly": {Engine: "tailscale"}}}
	got = profilesFor(lab, "headscale")
	if len(got) != 3 || got[0].Name != "default" || got[1].Name != "nightly" || got[1].Runnable || got[2].Name != "webserver" || !got[2].Runnable || got[2].Engine != "headscale" {
		t.Errorf("profiles with implicit default = %+v", got)
	}
}

func TestPageRunnerLogsQuotedNamesOnOneLineEach(t *testing.T) {
	dir := initProject(t)
	bad := "version: 1\ntests:\n  - {name: bad, from: nobody, to: db, port: 1, expect: allow}\n"
	if err := os.WriteFile(filepath.Join(dir, "tests", "bad.yaml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	run := pageRunner(dir, "0123abcd", "headscale", func(format string, a ...any) {
		_, _ = fmt.Fprintf(&logs, format, a...)
	})
	_, err := run(context.Background(), ui.RunRequest{Profile: "pr", Test: "bad \"name\"\nnext"}, nil)
	if err == nil {
		t.Fatal("a broken suite ran")
	}
	text := logs.String()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %q, want two", text)
	}
	if !strings.Contains(lines[0], `Starting a page run: profile "pr", test "bad \"name\"\nnext".`) {
		t.Errorf("start line = %q", lines[0])
	}
	if !strings.Contains(lines[1], `The page run ended: profile "pr", test "bad \"name\"\nnext": failed.`) {
		t.Errorf("end line = %q", lines[1])
	}
}
