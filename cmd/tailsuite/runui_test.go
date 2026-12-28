package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	_, err = runOnHeld(context.Background(), dir, "0123abcd", p, o, engine.Lowering{}, nil, nil, nil)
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
	_, err = runOnHeld(context.Background(), dir, "0123abcd", p, o, engine.Lowering{}, nil, nil, nil)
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
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		called = true
		return nil, nil
	}
	res, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("a refused tofu/ still reached the lab")
	}
	if res == nil || res.View == nil {
		t.Fatal("runFromPage returned no view")
	}
	v := res.View
	if len(v.Profiles) == 0 || v.Profiles[0].Name != "default" || !v.Profiles[0].Runnable {
		t.Errorf("view profiles = %+v", v)
	}
	if res.SavedVersion == "" {
		t.Error("runFromPage returned no saved results version")
	}
	if r == nil || r.Exit != 2 || r.Summary.Refused == 0 || r.Summary.Pass+r.Summary.Fail+r.Summary.Unknown != 0 {
		t.Fatalf("run = %+v", r)
	}
	for _, tr := range r.Tests {
		if tr.Skipped == "" && (tr.Result != runner.Refused || tr.Cause != "tofu") {
			t.Errorf("%s: %s cause %q", tr.Name, tr.Result, tr.Cause)
		}
	}
	if h := r.Headline; h == nil || h.Title != "None of the 9 paths could be proven open or closed." ||
		h.Policy != "Can't tell whether this policy is allow-all: tofu/ isn't tailsuite's module alone, so this policy may not be what it applies." {
		t.Errorf("headline = %+v, want no path proven, and no claim about a policy that tofu/ may not apply", h)
	}
	results := filepath.Join(dir, stateDir, "results.json")
	b, err := os.ReadFile(results)
	if err != nil {
		t.Fatalf("results file: %v", err)
	}
	fi, err := os.Stat(results)
	if err != nil {
		t.Fatal(err)
	}
	if want := ui.ResultsVersion(fi.ModTime(), b); res.SavedVersion != want {
		t.Errorf("saved version = %q, want the file write's version %q", res.SavedVersion, want)
	}
	var saved runner.Run
	if err := json.Unmarshal(b, &saved); err != nil || saved.Exit != r.Exit || saved.Summary != r.Summary {
		t.Errorf("saved results = %+v (%v), want exit %d summary %+v", saved, err, r.Exit, r.Summary)
	}
	if saved.Matrix == nil || saved.Matrix.Summary == nil || saved.Matrix.Summary.Refused != 9 {
		t.Errorf("saved matrix = %+v, want nine REFUSED cells", saved.Matrix)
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
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		called = true
		return nil, nil
	}
	res, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err == nil {
		t.Fatal("a broken suite ran")
	}
	if called || res != nil || r != nil {
		t.Errorf("called %v, result %v, run %v", called, res, r)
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
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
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

func TestRunFromPageCancelledBeforeSaveDropsResults(t *testing.T) {
	dir := initProject(t)
	extra := filepath.Join(dir, "tofu", "extra.tf")
	if err := os.WriteFile(extra, []byte(`resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte(`{"version":"keep"}`)
	results := filepath.Join(dir, stateDir, "results.json")
	if err := os.WriteFile(results, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, r, err := runFromPage(ctx, dir, suite.Options{}, "headscale", func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		t.Error("a cancelled run reached the lab")
		return nil, nil
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run: %v, want context.Canceled", err)
	}
	if res != nil || r != nil {
		t.Errorf("cancelled run returned result %v, run %v", res, r)
	}
	if b, _ := os.ReadFile(results); string(b) != string(sentinel) {
		t.Errorf("a cancelled run saved results %q", b)
	}
}

func TestRunFromPageSaveFailureFailsTheRun(t *testing.T) {
	dir := initProject(t)
	if err := os.WriteFile(filepath.Join(dir, stateDir), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		return &runner.Run{Engine: "headscale", Exit: 0}, nil
	}
	res, r, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err == nil || !strings.Contains(err.Error(), "saving the results") {
		t.Errorf("save failure: %v", err)
	}
	if res != nil || r == nil {
		t.Errorf("result %v run %v", res, r)
	}
}

func TestSaveResultsVersionNamesItsWriteNotALaterOne(t *testing.T) {
	dir := initProject(t)
	first, err := saveResults(dir, &runner.Run{Engine: "headscale", Exit: 0, Summary: runner.Summary{Pass: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if first == "" {
		t.Fatal("saveResults returned no version")
	}
	results := filepath.Join(dir, stateDir, "results.json")
	b, err := os.ReadFile(results)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(results)
	if err != nil {
		t.Fatal(err)
	}
	if want := ui.ResultsVersion(fi.ModTime(), b); first != want {
		t.Errorf("version = %q, want the saved file's version %q", first, want)
	}
	// A later write gets its own version and doesn't change the version
	// already returned for the page run's write (#99).
	second, err := saveResults(dir, &runner.Run{Engine: "headscale", Exit: 1, Summary: runner.Summary{Fail: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if second == "" || second == first {
		t.Errorf("second write version = %q, want a new version (first %q)", second, first)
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
	on := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		return &runner.Run{Engine: "headscale", Exit: 0}, nil
	}
	res, _, err := runFromPage(context.Background(), dir, suite.Options{}, "headscale", on)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.View == nil {
		t.Fatal("runFromPage returned no view")
	}
	v := res.View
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

func TestStartUIRefreshesViewAfterTerminalResults(t *testing.T) {
	dir := initProject(t)
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := startUI(context.Background(), dir, p, "", "headscale", false, false, false, nil, &lockedBuf{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.close)
	link, _, err := u.srv.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	base, secret, ok := strings.Cut(link, "/#")
	if !ok {
		t.Fatalf("link %q", link)
	}
	trade := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/session", nil)
	trade.Header.Set("Origin", base)
	trade.Header.Set("X-Tailsuite-Link", secret)
	rec := httptest.NewRecorder()
	u.srv.ServeHTTP(rec, trade)
	if rec.Code != http.StatusOK {
		t.Fatalf("trade: %d %s", rec.Code, rec.Body.Bytes())
	}
	var traded struct{ Session string }
	if err := json.Unmarshal(rec.Body.Bytes(), &traded); err != nil || traded.Session == "" {
		t.Fatalf("trade response: %s (%v)", rec.Body.Bytes(), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Tailsuite-Session", traded.Session)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	next := func() (string, string) {
		t.Helper()
		event := ""
		for sc.Scan() {
			line := sc.Text()
			if e, ok := strings.CutPrefix(line, "event: "); ok {
				event = e
			}
			if d, ok := strings.CutPrefix(line, "data: "); ok && event != "" {
				return event, d
			}
		}
		t.Fatalf("the stream ended: %v", sc.Err())
		return "", ""
	}
	if ev, data := next(); ev != "view" || !strings.Contains(data, "Engineers reach the web tier") {
		t.Fatalf("initial view %s %s", ev, data)
	}
	if ev, _ := next(); ev != "run" {
		t.Fatalf("initial run event = %s", ev)
	}

	// A terminal test after a policy edit: the page gets the new rules
	// and paths before the new results (#99).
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
	if _, err := saveResults(dir, &runner.Run{Engine: "headscale", Exit: 0, Summary: runner.Summary{Pass: 1}}); err != nil {
		t.Fatal(err)
	}
	ev, data := next()
	if ev != "view" {
		t.Fatalf("after terminal results: first event %s %s, want the refreshed view first", ev, data)
	}
	var view ui.View
	if err := json.Unmarshal([]byte(data), &view); err != nil {
		t.Fatalf("refreshed view %q: %v", data, err)
	}
	if len(view.Rules) != 2 {
		t.Errorf("refreshed view rules = %d, want 2: %+v", len(view.Rules), view.Rules)
	}
	for _, r := range view.Rules {
		if strings.Contains(r.Comment, "Engineers reach the web tier") {
			t.Errorf("the refreshed view still has the removed rule: %+v", r)
		}
	}
	for _, p := range view.Paths {
		if p.From == "laptop" && p.To == "server" {
			t.Errorf("the refreshed view still draws the removed path: %+v", p)
		}
	}
	if ev, data := next(); ev != "results" || !strings.Contains(data, `"pass":1`) {
		t.Errorf("after refreshed view: %s %s, want the results", ev, data)
	}

	// A broken suite during the refresh is a problem on the page, not a
	// reason to stop the UI, and the results still arrive after it.
	bad := "version: 1\ntests:\n  - {name: bad, from: nobody, to: db, port: 1, expect: allow}\n"
	if err := os.WriteFile(filepath.Join(dir, "tests", "bad.yaml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := saveResults(dir, &runner.Run{Engine: "headscale", Exit: 0, Summary: runner.Summary{Pass: 2}}); err != nil {
		t.Fatal(err)
	}
	ev, data = next()
	if ev != "view" {
		t.Fatalf("after breaking the suite: first event %s %s, want the refreshed view", ev, data)
	}
	var broken ui.View
	if err := json.Unmarshal([]byte(data), &broken); err != nil {
		t.Fatal(err)
	}
	if len(broken.Problems) == 0 {
		t.Errorf("refreshed view after a broken suite has no problems: %+v", broken)
	}
	if ev, data := next(); ev != "results" || !strings.Contains(data, `"pass":2`) {
		t.Errorf("after broken-suite refreshed view: %s %s, want the results", ev, data)
	}

	// A policy that no longer loads is an error from the refresher; the
	// server keeps its last good view and its stream alive.
	if err := os.WriteFile(pol, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := viewRefresher(dir, "headscale")(); err == nil {
		t.Error("a broken policy refreshed without an error")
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
	// A lab started with --engine tailscale when no profile names tailscale:
	// every profile is offered on the lab's engine instead of none runnable.
	onlyHeadscale := project.Lab{Profiles: map[string]project.Profile{"pr": {Engine: "headscale"}}}
	got = profilesFor(onlyHeadscale, "tailscale")
	if len(got) != 2 || got[0].Name != "default" || got[0].Engine != "tailscale" || !got[0].Runnable || got[1].Name != "pr" || got[1].Engine != "tailscale" || !got[1].Runnable {
		t.Errorf("profiles on an overridden tailscale lab = %+v", got)
	}
}

func TestPageRunDefaultProfileWithNoDefaultInLab(t *testing.T) {
	dir := initProject(t)
	labPath := filepath.Join(dir, "lab.yaml")
	labYAML, err := os.ReadFile(labPath)
	if err != nil {
		t.Fatal(err)
	}
	const def = "  default: { engine: headscale }\n"
	if !strings.Contains(string(labYAML), def) {
		t.Fatalf("the template lab.yaml has no %q", def)
	}
	if err := os.WriteFile(labPath, []byte(strings.Replace(string(labYAML), def, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	gotProfile := make(chan string, 1)
	run := func(ctx context.Context, req ui.RunRequest, progress func(int, int)) (*ui.RunResult, error) {
		res, _, err := runFromPage(ctx, dir, suite.Options{Profile: req.Profile, Test: req.Test}, "headscale",
			func(_ context.Context, _ string, _ *project.Project, o suite.Options, _ engine.Lowering, _ []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
				gotProfile <- o.Profile
				return &runner.Run{Engine: "headscale", Profile: o.Profile, Exit: 0}, nil
			})
		return res, err
	}
	results := filepath.Join(dir, stateDir, "results.json")
	srv, err := ui.Start(ui.Options{
		View:    ui.View{Project: "synthetic", Profiles: profilesFor(p.Lab, "headscale")},
		Results: results,
		Run:     run,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	link, _, err := srv.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	base, secret, ok := strings.Cut(link, "/#")
	if !ok {
		t.Fatalf("link %q", link)
	}
	trade := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/session", nil)
	trade.Header.Set("Origin", base)
	trade.Header.Set("X-Tailsuite-Link", secret)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, trade)
	if rec.Code != http.StatusOK {
		t.Fatalf("trade: %d %s", rec.Code, rec.Body.Bytes())
	}
	var traded struct{ Session string }
	if err := json.Unmarshal(rec.Body.Bytes(), &traded); err != nil || traded.Session == "" {
		t.Fatalf("trade response: %s (%v)", rec.Body.Bytes(), err)
	}
	post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/run", strings.NewReader(`{"after":0,"profile":"default"}`))
	post.Header.Set("Origin", base)
	post.Header.Set("X-Tailsuite-Session", traded.Session)
	post.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, post)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/run with profile default: %d %s", rec.Code, rec.Body.Bytes())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", base)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Tailsuite-Session", traded.Session)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	event, data := "", ""
	for sc.Scan() {
		line := sc.Text()
		if e, ok := strings.CutPrefix(line, "event: "); ok {
			event = e
		}
		if d, ok := strings.CutPrefix(line, "data: "); ok && event == "run" {
			data = d
			var st ui.RunState
			if err := json.Unmarshal([]byte(d), &st); err == nil && (st.Status == "done" || st.Status == "failed") {
				break
			}
		}
	}
	var st ui.RunState
	if err := json.Unmarshal([]byte(data), &st); err != nil {
		t.Fatalf("run event %q: %v", data, err)
	}
	if st.Status != "done" || st.Error != "" {
		t.Fatalf("page run with profiles and no default = %+v, want done", st)
	}
	if got := <-gotProfile; got != "default" {
		t.Errorf("the run resolved profile %q, want default", got)
	}
	if _, err := os.Stat(results); err != nil {
		t.Errorf("the successful page run saved no results: %v", err)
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

func TestRunFromPageUsesHeldLabsEngine(t *testing.T) {
	dir := initProject(t)
	for _, tc := range []struct {
		profile, labEngine string
	}{
		{"default", "tailscale"},
		{"nightly", "headscale"},
	} {
		var got suite.Options
		on := func(_ context.Context, _ string, _ *project.Project, o suite.Options, _ engine.Lowering, _ []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
			got = o
			return &runner.Run{Engine: o.Engine, Profile: o.Profile, Exit: 0}, nil
		}
		res, r, err := runFromPage(context.Background(), dir, suite.Options{Profile: tc.profile}, tc.labEngine, on)
		if err != nil {
			t.Fatalf("%s on %s: %v", tc.profile, tc.labEngine, err)
		}
		if got.Engine != tc.labEngine || got.Profile != tc.profile || r.Engine != tc.labEngine || res == nil || res.View == nil {
			t.Errorf("%s on %s: options %+v, run %+v, result %+v", tc.profile, tc.labEngine, got, r, res)
		}
	}
}
