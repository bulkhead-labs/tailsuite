//go:build integration && unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/ui"
)

// The CLI on a real headscale lab, from init to down, with the node agent
// embedded:
//
//	go generate ./internal/agentbin && go test -tags integration ./cmd/tailsuite/

func TestInitUpTestDown(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	dir := initProject(t)
	gap := engineGatewayWarning(t)
	t.Cleanup(func() {
		if st, ok, _ := readState(dir); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})

	// With no lab up, test starts one of its own and tears it down.
	code, out, errOut := runCmd(t, "test", "--dir", dir, "--json")
	if code != 0 {
		t.Fatalf("test with no lab up: exit %d\n%s\n%s", code, out, errOut)
	}
	checkGatewayWarning(t, "test's own lab", gap, out, errOut, 1)
	checkMatrixStarts(t, "test's own lab", errOut, 1)
	own := results(t, out)
	if own.Summary.Pass == 0 || own.Summary.Fail != 0 {
		t.Errorf("the template's suite: %+v", own.Summary)
	}
	checkTemplateMatrix(t, "test's own lab", own, startupCells)
	checkHeadline(t, "test's own lab", own, startupLines, true)
	checkBaseline(t, "test's own lab", own, startupBaseline, runner.PathSummary{Open: 1, Expected: 1, Closed: 62, Refused: 21})
	if _, ok, _ := readState(dir); ok {
		t.Error("test's own lab left a lab state")
	}

	stop, upOut, upErr := startUp(t, dir)
	checkGatewayWarning(t, "up", gap, upOut.String(), upErr.String(), 1)
	st, ok, err := readState(dir)
	if !ok || err != nil {
		t.Fatalf("up left no lab state: %v", err)
	}
	if code, _, errOut := runCmd(t, "up", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "already up") {
		t.Errorf("a second up: exit %d, %q", code, errOut)
	}

	// On the lab up left, the same results.
	code, out, errOut = runCmd(t, "test", "--dir", dir, "--json")
	if code != 0 {
		t.Fatalf("test on the lab: exit %d\n%s", code, errOut)
	}
	checkGatewayWarning(t, "test on up's lab", gap, out, errOut, 0)
	checkMatrixStarts(t, "test on up's lab", errOut, 1)
	if strings.Contains(errOut, "starting one") {
		t.Fatalf("test started its own lab with up's running: %s", errOut)
	}
	// up serves the local UI: the map, then that run's results (#11).
	base, sess := checkUI(t, upOut.String())
	onUp := results(t, out)
	if onUp.Summary != own.Summary {
		t.Errorf("on the lab that's up: %+v; on its own lab: %+v", onUp.Summary, own.Summary)
	}
	checkTemplateMatrix(t, "up's lab", onUp, startupCells)
	checkHeadline(t, "up's lab", onUp, startupLines, true)
	checkBaseline(t, "up's lab", onUp, startupBaseline, runner.PathSummary{Open: 1, Expected: 1, Closed: 62, Refused: 21})
	onlyDeclared(t, st, dir)

	// From here db also answers on a port lab.yaml doesn't declare. No run
	// counts it (0050). tailsuite can't listen there itself, so what the
	// baseline pack would have asked of it isn't proven (0053).
	if openUndeclared(t, st, "db", 6379, "laptop") {
		t.Error("startup lets laptop reach db:6379")
	}
	code, out, _ = runCmd(t, "test", "--dir", dir, "--strict")
	if code != 2 {
		t.Errorf("test --strict with unproven results: exit %d, want 2", code)
	}
	inText := checkText(t, "in the terminal", dir, out)
	checkHeadline(t, "in the terminal", inText, startupLines, true)
	checkBaseline(t, "in the terminal", inText, startupBaseline, runner.PathSummary{Open: 1, Expected: 1, Closed: 60, Unknown: 2, Refused: 21})

	// Page runs (decision 0038): the full suite gives the same summary on
	// the same lab, never a second lab, and a second POST while busy is a
	// 409 carrying the current state.
	labsBefore := dockerRuns(t)
	goroutinesBefore, socketsBefore := runtime.NumGoroutine(), openSocketFDs()
	code, body := uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":0}`)
	if code != http.StatusAccepted {
		t.Fatalf("page run: %d %s", code, body)
	}
	var first ui.RunState
	if err := json.Unmarshal(body, &first); err != nil {
		t.Fatal(err)
	}
	if first.ID != 1 || first.Status != "running" {
		t.Errorf("first page run state = %+v", first)
	}
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":1}`)
	if code != http.StatusConflict {
		t.Errorf("a second page POST while busy: %d %s", code, body)
	}
	done := waitUIRunStatus(t, base, sess, "done")
	if done.ID != 1 || done.Error != "" || done.Ended.IsZero() {
		t.Errorf("finished page run state = %+v", done)
	}
	if labsAfter := dockerRuns(t); !slices.Equal(labsBefore, labsAfter) || !slices.Contains(labsAfter, st.Run) {
		t.Errorf("page run changed the labs: before %v, after %v", labsBefore, labsAfter)
	}
	page := savedResults(t, dir)
	if page.Summary != own.Summary || page.Exit != own.Exit {
		t.Errorf("page run on up's lab: %+v exit %d; test's own lab: %+v exit %d", page.Summary, page.Exit, own.Summary, own.Exit)
	}
	checkTemplateMatrix(t, "the page's run", page, startupCells)
	checkHeadline(t, "the page's run", page, startupLines, true)
	inText.Strict, inText.Exit = page.Strict, page.Exit // the page has no --strict
	if diff := runner.Compare(&inText, &page); diff != nil {
		t.Errorf("the page's run and the terminal's differ:\n%s", strings.Join(diff, "\n"))
	}

	// One test by exact name: only it runs, and the others are skipped by
	// the test flag.
	const one = "laptops can't reach the database"
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":1,"test":"laptops can't reach the database"}`)
	if code != http.StatusAccepted {
		t.Fatalf("one-test page run: %d %s", code, body)
	}
	if done := waitUIRunStatus(t, base, sess, "done"); done.ID != 2 {
		t.Errorf("one-test run id = %d, want 2", done.ID)
	}
	oneRun := savedResults(t, dir)
	if m := oneRun.Matrix; m == nil || len(m.Cells) != 0 || m.Summary != nil || m.SkippedBy == nil || m.SkippedBy.Flag != "test" || m.SkippedBy.Value != one {
		t.Errorf("a one-test run's matrix isn't left out by the test flag: %+v", m)
	}
	if b := oneRun.Baseline; b == nil || b.Summary != (runner.BaselineSummary{Skipped: 3}) || b.Checks[0].SkippedBy == nil || b.Checks[0].SkippedBy.Flag != "test" {
		t.Errorf("a one-test run's baseline isn't left out by the test flag: %+v", b)
	}
	checkHeadline(t, "a one-test run", oneRun, [3]string{"Open paths weren't checked in this run (test " + one + ").", "", startupLines[2]}, false)
	for _, tr := range oneRun.Tests {
		if tr.Name == one {
			if tr.Skipped != "" || tr.Result != runner.Pass {
				t.Errorf("the one test: %+v", tr)
			}
			continue
		}
		if tr.SkippedBy == nil || tr.SkippedBy.Flag != "test" || tr.SkippedBy.Value != one {
			t.Errorf("%s wasn't left out by the test flag: %+v", tr.Name, tr)
		}
	}

	// Stop cancels a run and drops its results, and the server can run
	// again afterwards.
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":2}`)
	if code != http.StatusAccepted {
		t.Fatalf("run before stop: %d %s", code, body)
	}
	code, body = uiCall(t, http.MethodDelete, base, sess, "/api/run", `{"id":3}`)
	if code != http.StatusAccepted {
		t.Fatalf("stop page run: %d %s", code, body)
	}
	if st := waitUIRunStatus(t, base, sess, "stopped"); st.ID != 3 {
		t.Errorf("stopped run = %+v", st)
	}
	if afterStop := savedResults(t, dir); afterStop.Summary != oneRun.Summary {
		t.Errorf("a stopped run replaced the results: %+v", afterStop.Summary)
	}
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":3,"test":"the web tier reaches the database"}`)
	if code != http.StatusAccepted {
		t.Fatalf("clean run after stop: %d %s", code, body)
	}
	if done := waitUIRunStatus(t, base, sess, "done"); done.ID != 4 {
		t.Errorf("clean run after stop id = %d, want 4", done.ID)
	}
	// Several page runs in one up must not leak goroutines or sockets;
	// each page run opens a Docker client and must close it (0038 risks).
	waitGoroutinesAtMost(t, goroutinesBefore+2)
	waitSocketFDsAtMost(t, socketsBefore)

	// A device whose tags change needs a new lab: its node keeps the tags
	// it joined with.
	tfvars := filepath.Join(dir, "tofu", "tailnet.auto.tfvars")
	tv, err := os.ReadFile(tfvars)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tfvars, []byte(strings.Replace(string(tv), `["tag:prod"]`, `["tag:prod", "tag:db"]`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "changed a device") || out != "" {
		t.Errorf("test after a device's tags changed: exit %d, %q, %q", code, errOut, out)
	}
	if err := os.WriteFile(tfvars, tv, 0o600); err != nil {
		t.Fatal(err)
	}

	// A lab started by another build: its agent and images may differ.
	other := st
	other.Build.Agent = strings.Repeat("0", 64)
	if err := writeState(dir, other); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "test", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "another tailsuite build") {
		t.Errorf("test on another build's lab: exit %d, %q", code, errOut)
	}
	if err := writeState(dir, st); err != nil {
		t.Fatal(err)
	}

	// A policy applied by another process during a run unproves it.
	stillHolds(t, st)

	// A policy changed after up reaches the lab before any probe: with
	// engineers' grant gone, their test fails.
	pol := filepath.Join(dir, "policy.hujson")
	b, err := os.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	grant := `{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},`
	if !strings.Contains(string(b), grant) {
		t.Fatalf("the template's policy has no %s", grant)
	}
	if err := os.WriteFile(pol, []byte(strings.Replace(string(b), grant, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCmd(t, "test", "--dir", dir, "--json", "--run", "engineers reach the web tier")
	checkMatrixStarts(t, "a narrowed run", errOut, 0)
	if code != 1 {
		t.Errorf("test after the grant was removed: exit %d, want 1\n%s", code, out)
	}
	if got := results(t, out); got.Summary.Fail == 0 {
		t.Errorf("no FAIL after the grant was removed: %+v", got.Summary)
	}
	// In a full run the FAIL goes first, above what's open now.
	code, out, _ = runCmd(t, "test", "--dir", dir)
	if code != 1 {
		t.Errorf("a full test after the grant was removed: exit %d, want 1\n%s", code, out)
	}
	checkHeadline(t, "with the grant removed", checkText(t, "with the grant removed", dir, out), [3]string{
		"1 of 9 paths is open, 5 are closed, and 3 couldn't be proven.",
		"4 devices. The one path proven open reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",
		startupLines[2],
	}, false)
	// The terminal test wrote results after the policy edit: the page's
	// view follows the new project before the next page run (#99).
	terminalView := uiView(t, base, sess)
	if len(terminalView.Rules) != 2 {
		t.Errorf("view after the terminal test rules = %d, want 2: %+v", len(terminalView.Rules), terminalView.Rules)
	}
	for _, r := range terminalView.Rules {
		if strings.Contains(r.Comment, "Engineers reach the web tier") {
			t.Errorf("the view after the terminal test still has the removed rule: %+v", r)
		}
	}
	for _, p := range terminalView.Paths {
		if p.From == "laptop" && p.To == "server" {
			t.Errorf("the view after the terminal test still draws the removed path: %+v", p)
		}
	}

	// A page run after the policy edit gives a FAIL and rebuilds the view
	// without the removed rule.
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":4,"test":"engineers reach the web tier"}`)
	if code != http.StatusAccepted {
		t.Fatalf("page run after the grant was removed: %d %s", code, body)
	}
	if done := waitUIRunStatus(t, base, sess, "done"); done.ID != 5 {
		t.Errorf("edited-policy page run id = %d, want 5", done.ID)
	}
	edited := savedResults(t, dir)
	if edited.Summary.Fail == 0 || edited.Exit != 1 {
		t.Errorf("page run after the grant was removed: %+v exit %d", edited.Summary, edited.Exit)
	}
	view := uiView(t, base, sess)
	for _, r := range view.Rules {
		if strings.Contains(r.Comment, "Engineers reach the web tier") {
			t.Errorf("the rebuilt view still has the removed rule: %+v", r)
		}
	}
	if len(view.Rules) != 2 {
		t.Errorf("rebuilt view rules = %d, want 2: %+v", len(view.Rules), view.Rules)
	}

	// Ctrl-C during a page run closes the UI, cancels the run and tears the
	// lab down, leaving nothing behind.
	code, body = uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":5}`)
	if code != http.StatusAccepted {
		t.Fatalf("page run before Ctrl-C: %d %s", code, body)
	}
	if code := stop(); code != 0 {
		t.Fatalf("up after Ctrl-C: exit %d", code)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("up left the lab state")
	}
	if alive, err := runAlive(context.Background(), st.Run); alive || err != nil {
		t.Errorf("run %s after up stopped: alive %v, %v", st.Run, alive, err)
	}
	if code, out, _ := runCmd(t, "down", "--dir", dir); code != 0 || !strings.Contains(out, "No lab is up") {
		t.Errorf("a second down: exit %d, %q", code, out)
	}

	// A state left by a lab that's gone: test says so, and starts its own.
	if err := writeState(dir, st); err != nil {
		t.Fatal(err)
	}
	code, goneOut, errOut := runCmd(t, "test", "--dir", dir, "--run", "the web tier reaches the database")
	if code != 0 || !strings.Contains(errOut, "is gone") || !strings.Contains(errOut, "starting one") {
		t.Errorf("test with a gone lab's state: exit %d, %q", code, errOut)
	}
	checkGatewayWarning(t, "test's lab after a gone lab", gap, goneOut, errOut, 1)
	if _, ok, _ := readState(dir); ok {
		t.Error("the gone lab's state is still there")
	}
}

// startupCells are the nine paths of the startup template on headscale,
// which refuses its IP set.
var startupCells = map[string]runner.CellState{
	"laptop>server:80": runner.CellOpen, "bobs-laptop>server:80": runner.CellOpen, "server>db:5432": runner.CellOpen,
	"laptop>db:5432": runner.CellClosed, "db>server:80": runner.CellClosed,
	"laptop>server:9000": runner.CellClosed, "db>server:9000": runner.CellClosed,
	"bobs-laptop>db:5432": runner.CellRefused, "bobs-laptop>server:9000": runner.CellRefused,
}

// What a run says first on each template, on any engine (0050).
var (
	startupLines = [3]string{
		"3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.",
		"4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",
		"This policy has no allow-all rule (* to * on every port).",
	}
	wideOpenLines = [3]string{
		"All 9 paths checked are open.",
		"4 devices. 3 of the open paths reach an admin port (Postgres, 5432).",
		"This policy is allow-all: grant 1 lets every device reach every other on every port.",
	}
)

// What the baseline pack says of each template (0053).
var (
	startupBaseline  = [3]runner.BaselineResult{runner.BaselineRefused, runner.Clean, runner.Clean}
	wideOpenBaseline = [3]runner.BaselineResult{runner.Finding, runner.Finding, runner.Clean}
)

// checkHeadline checks a run's three lines, and whether they lead.
func checkHeadline(t *testing.T, what string, r runner.Run, want [3]string, leads bool) {
	t.Helper()
	h := r.Headline
	if h == nil {
		t.Errorf("%s: no headline", what)
		return
	}
	if got := [3]string{h.Title, h.Detail, h.Policy}; got != want || h.Leads != leads {
		t.Errorf("%s: leads %v, want %v:\n%s\nwant:\n%s", what, h.Leads, leads, strings.Join(got[:], "\n"), strings.Join(want[:], "\n"))
	}
}

// checkBaseline checks what the baseline pack says of a template: its three
// results, admin ports, wildcard sources and Funnel, and its paths to an
// admin port. The lab has to have proven each: the destination answered on an
// open one, and a live control stands behind a closed one.
func checkBaseline(t *testing.T, what string, r runner.Run, want [3]runner.BaselineResult, paths runner.PathSummary) {
	t.Helper()
	if r.Baseline == nil || len(r.Baseline.Checks) != 3 {
		t.Errorf("%s: the baseline is %+v", what, r.Baseline)
		return
	}
	c := r.Baseline.Checks
	if got := [3]runner.BaselineResult{c[0].Result, c[1].Result, c[2].Result}; got != want {
		t.Errorf("%s: the baseline says %v, want %v: %s %s %s", what, got, want, c[0].Title, c[1].Title, c[2].Title)
	}
	if c[0].Summary == nil || *c[0].Summary != paths {
		t.Errorf("%s: paths to an admin port: %+v, want %+v", what, c[0].Summary, paths)
	}
	for _, p := range c[0].Paths {
		if p.State == runner.CellOpen && (p.Outcome == nil || p.Outcome.Peer != p.To) || p.State == runner.CellClosed && (p.Control == nil || !p.Control.Alive) {
			t.Errorf("%s: %s to %s:%d is %s: outcome %+v, control %+v", what, p.From, p.To, p.Port, p.State, p.Outcome, p.Control)
		}
	}
	if wild := c[1]; wild.AllowAll != strings.HasPrefix(r.Headline.Policy, "This policy is allow-all") {
		t.Errorf("%s: allow-all is %v in the baseline, and the headline says: %s", what, wild.AllowAll, r.Headline.Policy)
	}
}

// checkText checks what test printed for a person against the run it saved,
// which it returns: the same sentences, first of all, or after the FAIL.
func checkText(t *testing.T, what, dir, out string) runner.Run {
	t.Helper()
	r := savedResults(t, dir)
	if r.Headline == nil {
		t.Fatalf("%s: no headline saved", what)
	}
	_, body, _ := strings.Cut(out, "\n\n") // below the line that names the run
	at := strings.Index(body, r.Headline.Title+"\n"+r.Headline.Detail+"\n"+r.Headline.Policy+"\n")
	fail := strings.Index(body, "  FAIL ")
	if first := fail < 0; at < 0 || first != (at == 0) || !first && fail > at || first != (r.Summary.Fail == 0) {
		t.Errorf("%s: want the saved run's lines first, or below a FAIL. It saved %+v and printed:\n%s", what, *r.Headline, out)
	}
	return r
}

// checkTemplateMatrix checks a template's paths, and that the lab proved
// each one: the destination itself answered on an open path, and a live
// control stands behind a closed one.
func checkTemplateMatrix(t *testing.T, what string, r runner.Run, want map[string]runner.CellState) {
	t.Helper()
	if r.Matrix == nil || r.Matrix.Summary == nil {
		t.Errorf("%s: no matrix: %+v", what, r.Matrix)
		return
	}
	got := map[string]runner.CellState{}
	for _, c := range r.Matrix.Cells {
		path := fmt.Sprintf("%s>%s:%d", c.From, c.To, c.Port)
		got[path] = c.State
		if c.State == runner.CellOpen && (c.Outcome == nil || c.Outcome.Peer != c.To) {
			t.Errorf("%s: %s is open, but %s didn't answer: %+v", what, path, c.To, c.Outcome)
		}
		if c.State == runner.CellClosed && (c.Control == nil || !c.Control.Alive) {
			t.Errorf("%s: %s is closed with no live control: %+v", what, path, c.Control)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s: the matrix is %v, want %v", what, got, want)
	}
	var sum runner.MatrixSummary
	for _, s := range want {
		switch s {
		case runner.CellOpen:
			sum.Open++
		case runner.CellClosed:
			sum.Closed++
		case runner.CellUnknown:
			sum.Unknown++
		case runner.CellRefused:
			sum.Refused++
		}
	}
	if s := *r.Matrix.Summary; s != sum {
		t.Errorf("%s: matrix summary %+v, want %+v", what, s, sum)
	}
}

// The wide-open template, as its user meets it: every path open, then the
// test its comments offer, which fails, then a narrower policy, which
// passes that test and closes the paths nobody asked for.
func TestWideOpenTemplate(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	dir := initTemplate(t, "wide-open")
	t.Cleanup(func() {
		if st, ok, _ := readState(dir); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})
	stop, upOut, _ := startUp(t, dir)
	st, ok, err := readState(dir)
	if !ok || err != nil {
		t.Fatalf("up left no lab state: %v", err)
	}
	test := func(what string, exit int, want runner.Summary) runner.Run {
		t.Helper()
		code, out, errOut := runCmd(t, "test", "--dir", dir, "--json", "--strict")
		if code != exit {
			t.Fatalf("%s: exit %d, want %d\n%s\n%s", what, code, exit, out, errOut)
		}
		if strings.Contains(errOut, "starting one") {
			t.Fatalf("%s: test started its own lab with up's running: %s", what, errOut)
		}
		r := results(t, out)
		// Only a test no engine can prove, for the rule it depends on, warns.
		warned := len(r.Warnings) == 0
		if what == nullDestination {
			warned = len(r.Warnings) == 1 && strings.Contains(r.Warnings[0], "so no engine ever proves it")
		}
		if r.Summary != want || !warned {
			t.Errorf("%s: %+v, warnings %q; want %+v", what, r.Summary, r.Warnings, want)
		}
		return r
	}

	open := map[string]runner.CellState{}
	for path := range startupCells { // the same devices and ports
		open[path] = runner.CellOpen
	}
	shipped := test("as shipped", 0, runner.Summary{Pass: 2})
	checkTemplateMatrix(t, "as shipped", shipped, open)
	checkHeadline(t, "as shipped", shipped, wideOpenLines, true)
	checkBaseline(t, "as shipped", shipped, wideOpenBaseline, runner.PathSummary{Open: 84, Expected: 1})
	onlyDeclared(t, st, dir)
	baselineOptions(t, dir)

	// db answers on a port lab.yaml doesn't declare, and laptop reaches it.
	// It's still nine paths, and the same three lines (0050), in the
	// terminal and from the page. The baseline pack can't listen there, so it
	// says nothing of that port (0053).
	if !openUndeclared(t, st, "db", 6379, "laptop") {
		t.Error("allow-all doesn't let laptop reach db:6379, so this shows nothing about counting it")
	}
	code, out, errOut := runCmd(t, "test", "--dir", dir, "--strict")
	if code != 0 {
		t.Errorf("with an undeclared listener: exit %d\n%s\n%s", code, out, errOut)
	}
	inText := checkText(t, "with an undeclared listener", dir, out)
	checkTemplateMatrix(t, "with an undeclared listener", inText, open)
	checkHeadline(t, "with an undeclared listener", inText, wideOpenLines, true)
	checkBaseline(t, "with an undeclared listener", inText, wideOpenBaseline, runner.PathSummary{Open: 81, Expected: 1, Unknown: 3})
	base, sess := uiAuth(t, upOut.String())
	if code, body := uiCall(t, http.MethodPost, base, sess, "/api/run", `{"after":0}`); code != http.StatusAccepted {
		t.Fatalf("page run: %d %s", code, body)
	}
	waitUIRunStatus(t, base, sess, "done")
	page := savedResults(t, dir)
	page.Strict = shipped.Strict // the page has no --strict
	if diff := runner.Compare(&inText, &page); diff != nil {
		t.Errorf("the terminal and the page differ:\n%s", strings.Join(diff, "\n"))
	}
	shipped.Baseline, inText.Baseline = nil, nil // which the listener does change
	if diff := runner.Compare(&shipped, &inText); diff != nil {
		t.Errorf("--json and text differ:\n%s", strings.Join(diff, "\n"))
	}

	wideOpenPolicyForms(t, dir, open, test)

	// The deny test the template offers, uncommented as an editor does it:
	// "# " comes off each line of the file's last paragraph, which must hold
	// the test and none of the prose above it.
	const deny = "laptops can't reach the database"
	edit(t, filepath.Join(dir, "tests", "wide-open.yaml"), func(s string) string {
		i := strings.LastIndex(s, "\n\n")
		return s[:i+1] + strings.ReplaceAll(s[i+1:], "\n# ", "\n")
	})
	r := test("with the deny test", 1, runner.Summary{Pass: 2, Fail: 1})
	checkTemplateMatrix(t, "with the deny test", r, open)
	for _, tr := range r.Tests {
		if (tr.Name == deny) != (tr.Result == runner.Fail) {
			t.Errorf("with the deny test: %q is %s; want only %q to fail", tr.Name, tr.Result, deny)
		}
	}
	// The same three lines, and now the FAIL goes first.
	checkHeadline(t, "with the deny test", r, wideOpenLines, false)
	if code, out, _ := runCmd(t, "test", "--dir", dir); code != 1 {
		t.Errorf("with the deny test, in the terminal: exit %d, want 1\n%s", code, out)
	} else {
		checkHeadline(t, "with the deny test, in the terminal", checkText(t, "with the deny test", dir, out), wideOpenLines, false)
	}

	// Narrowed to startup's first two grants. Paths that close on this lab
	// show that open came from the policy, not from a lab that lets
	// everything through.
	edit(t, filepath.Join(dir, "policy.hujson"), func(s string) string {
		return strings.Replace(s, `{"src": ["*"], "dst": ["*"], "ip": ["*"]},`,
			`{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},`, 1)
	})
	narrowed := test("narrowed", 0, runner.Summary{Pass: 3})
	checkTemplateMatrix(t, "narrowed", narrowed, map[string]runner.CellState{
		"laptop>server:80": runner.CellOpen, "bobs-laptop>server:80": runner.CellOpen, "server>db:5432": runner.CellOpen,
		"laptop>db:5432": runner.CellClosed, "bobs-laptop>db:5432": runner.CellClosed, "db>server:80": runner.CellClosed,
		"laptop>server:9000": runner.CellClosed, "bobs-laptop>server:9000": runner.CellClosed, "db>server:9000": runner.CellClosed,
	})
	checkBaseline(t, "narrowed", narrowed, [3]runner.BaselineResult{runner.BaselineUnknown, runner.Clean, runner.Clean}, runner.PathSummary{Open: 1, Expected: 1, Closed: 80, Unknown: 3})
	checkHeadline(t, "narrowed", narrowed, [3]string{
		"3 of the 9 paths checked are open.",
		"4 devices. 1 of the open paths reaches an admin port (Postgres, 5432).",
		startupLines[2],
	}, true)

	if code := stop(); code != 0 {
		t.Fatalf("up after Ctrl-C: exit %d", code)
	}
	if _, ok, _ := readState(dir); ok {
		t.Error("up left the lab state")
	}
	if alive, err := runAlive(context.Background(), st.Run); alive || err != nil {
		t.Errorf("run %s after up stopped: alive %v, %v", st.Run, alive, err)
	}
}

// baselineOptions runs the pack alone, and in a profile that fails on its
// findings, on the lab that's up.
func baselineOptions(t *testing.T, dir string) {
	t.Helper()
	code, out, errOut := runCmd(t, "test", "--dir", dir, "--json", "--strict", "--only", "source:baseline")
	if alone := results(t, out); code != 0 || alone.Baseline.Summary != (runner.BaselineSummary{Findings: 2, Clean: 1}) || alone.Summary != (runner.Summary{Skipped: 2}) || alone.Matrix.SkippedBy == nil {
		t.Errorf("the pack alone: exit %d, %+v, tests %+v\n%s", code, alone.Baseline.Summary, alone.Summary, errOut)
	}
	lab := filepath.Join(dir, "lab.yaml")
	edit(t, lab, func(s string) string {
		return strings.Replace(s, "  pr: { engine: headscale,", "  pr: { findings: fail, engine: headscale,", 1)
	})
	code, out, _ = runCmd(t, "test", "--dir", dir, "--profile", "pr")
	if r := checkText(t, "findings fail", dir, out); code != 1 || r.Exit != 1 || !r.Baseline.Fails || r.Summary.Fail != 0 || !strings.HasSuffix(out, "FAIL: baseline findings, and this profile fails on them\n") {
		t.Errorf("findings fail: exit %d\n%s", code, out)
	}
	if code, out, _ = runCmd(t, "test", "--dir", dir, "--profile", "pr", "--skip", "source:baseline"); code != 0 || !strings.Contains(out, "Baseline checks weren't run (skip source:baseline).") {
		t.Errorf("findings fail, and the pack left out: exit %d\n%s", code, out)
	}
}

// onlyDeclared checks that every node of up's lab listens on what lab.yaml
// declares and nothing else of tailsuite's: no stand-in outlives its run.
func onlyDeclared(t *testing.T, st labState, dir string) {
	t.Helper()
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sb, lab := attach(t, st)
	for _, n := range lab.Nodes() {
		s, err := control.Start(ctx, sb, n.Sandbox)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := s.Listeners(ctx)
		_ = s.Close()
		if err != nil {
			t.Fatal(err)
		}
		want := []agent.Listener{}
		for _, l := range p.Lab.Devices[n.Name].Listen {
			want = append(want, agent.Listener{Proto: l.Proto, Port: l.Port})
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s listens on %+v after the run, want %+v", n.Name, got, want)
		}
	}
}

// nullDestination is the one form below whose rule nobody can read.
const nullDestination = "a null destination"

// wideOpenPolicyForms rewrites the wide-open template's one rule in the forms
// decision 0050 tells apart, and puts it back. What the file is called has to
// fit what the lab lets through: nothing called allow-all may close a path.
func wideOpenPolicyForms(t *testing.T, dir string, open map[string]runner.CellState, test func(string, int, runner.Summary) runner.Run) {
	t.Helper()
	every := func(s runner.CellState) map[string]runner.CellState {
		cells := maps.Clone(open)
		for path := range cells {
			cells[path] = s
		}
		return cells
	}
	pol := filepath.Join(dir, "policy.hujson")
	shipped, err := os.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	const grants = `"grants": [
		// Allow all: every device reaches every other device, on every port.
		{"src": ["*"], "dst": ["*"], "ip": ["*"]},
	],`
	pass := runner.Summary{Pass: 2}
	open81 := runner.PathSummary{Open: 81, Expected: 1, Unknown: 3}
	fromServerRefused := every(runner.CellOpen)
	fromServerRefused["server>db:5432"] = runner.CellRefused
	for _, c := range []struct {
		what, policy string
		exit         int
		sum          runner.Summary
		cells        map[string]runner.CellState
		want         [3]string
		wildcard     runner.BaselineResult
		funnel       runner.BaselineResult
		admin        runner.PathSummary // db:6379 has a listener that isn't tailsuite's
	}{
		{"the rule as an ACL", `"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],`, 0, pass, every(runner.CellOpen), [3]string{
			wideOpenLines[0], wideOpenLines[1], "This policy is allow-all: acl 1 lets every device reach every other on every port.",
		}, runner.Finding, runner.Clean, open81},
		{"no section", ``, 0, pass, every(runner.CellOpen), [3]string{
			wideOpenLines[0], wideOpenLines[1], "This policy is allow-all: with no acls or grants section, Tailscale lets every device reach every other on every port.",
		}, runner.Finding, runner.Clean, open81},
		{"an empty section", `"grants": [],`, 1, runner.Summary{Fail: 2}, every(runner.CellClosed), [3]string{
			"None of the 9 paths checked is open.", "4 devices. None of the 3 paths to an admin port (Postgres, 5432) is open.", startupLines[2],
		}, runner.Clean, runner.Clean, runner.PathSummary{Closed: 81, Unknown: 3}},
		{"TCP only", `"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:*"]}],`, 0, pass, every(runner.CellOpen), [3]string{
			wideOpenLines[0], wideOpenLines[1], startupLines[2],
		}, runner.Finding, runner.Clean, open81},
		{"an address range that holds every device", `"grants": [{"src": ["100.64.0.0/10"], "dst": ["*"], "ip": ["*"]}],`, 0, pass, every(runner.CellOpen), [3]string{
			wideOpenLines[0], wideOpenLines[1], startupLines[2],
		}, runner.Clean, runner.Clean, open81},
		// Nobody says what the second rule opens, so nothing from server, its one
		// source, can be proven: one of its paths is the matrix's (0056).
		{nullDestination, `"grants": [{"src": ["100.64.0.0/10"], "dst": ["*"], "ip": ["*"]}, {"src": ["tag:prod"], "dst": null, "ip": ["5432"]}],`, 2, runner.Summary{Pass: 1, Refused: 1}, fromServerRefused, [3]string{
			"8 of 9 paths are open, and 1 couldn't be proven.",
			"4 devices. 2 of the open paths reach an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",
			startupLines[2],
		}, runner.BaselineUnknown, runner.Clean, runner.PathSummary{Open: 61, Unknown: 2, Refused: 21}},
		{"a posture", `"postures": {"posture:mac": ["node:os == 'macos'"]},
	"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:mac"]}],`, 2, runner.Summary{Refused: 2}, every(runner.CellRefused), [3]string{
			"None of the 9 paths could be proven open or closed.",
			"4 devices. None of the 3 paths to an admin port (Postgres, 5432) could be proven open or closed.",
			"Can't tell whether this policy is allow-all: grant 1 covers every device and port, but only for devices that meet its srcPosture.",
		}, runner.BaselineRefused, runner.Clean, runner.PathSummary{Refused: 84}},
		// The lab never holds the first rule: the second opens every path.
		{"a rule left out, beside one that opens its paths", `"ipsets": {"ipset:office": ["add 192.0.2.0/24"]}, "postures": {"posture:mac": ["node:os == 'macos'"]},
	"grants": [{"src": ["*"], "dst": ["ipset:office", "tag:db"], "ip": ["5432"], "srcPosture": ["posture:mac"]}, {"src": ["100.64.0.0/10"], "dst": ["*"], "ip": ["*"]}],`, 2, runner.Summary{Refused: 2}, every(runner.CellOpen), [3]string{
			wideOpenLines[0], wideOpenLines[1], startupLines[2],
		}, runner.BaselineRefused, runner.Clean, runner.PathSummary{Open: 81, Expected: 1, Refused: 3}},
	} {
		edit(t, pol, func(string) string { return strings.Replace(string(shipped), grants, c.policy, 1) })
		r := test(c.what, c.exit, c.sum)
		checkTemplateMatrix(t, c.what, r, c.cells)
		checkHeadline(t, c.what, r, c.want, c.exit != 1)
		admin := runner.BaselineUnknown
		switch {
		case c.admin.Open > c.admin.Expected:
			admin = runner.Finding
		case c.admin.Refused > 0:
			admin = runner.BaselineRefused
		}
		checkBaseline(t, c.what, r, [3]runner.BaselineResult{admin, c.wildcard, c.funnel}, c.admin)
	}

	// Every device to one port of one device: a wildcard finding, and not
	// allow-all. With Funnel allowed on the web tier, the file says so, and
	// both engines leave the entry out, so none of server's 42 paths can be
	// judged: two are left to the port on db that something else answers.
	edit(t, pol, func(string) string {
		return strings.Replace(string(shipped), grants, `"nodeAttrs": [{"target": ["tag:prod"], "attr": ["funnel"]}],
	"grants": [{"src": ["*"], "dst": ["tag:db"], "ip": ["tcp:5432"]}, {"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]}],`, 1)
	})
	funnel := test("Funnel on the web tier", 2, runner.Summary{Refused: 2})
	checkBaseline(t, "Funnel on the web tier", funnel, [3]runner.BaselineResult{runner.Finding, runner.BaselineRefused, runner.Finding}, runner.PathSummary{Open: 2, Closed: 38, Unknown: 2, Refused: 42})
	if c := funnel.Baseline.Checks[2]; c.Proof != runner.ProofConfig || !slices.Equal(c.Entries, []string{"/nodeAttrs/0"}) {
		t.Errorf("Funnel: %+v", c)
	}
	edit(t, pol, func(s string) string {
		return strings.Replace(s, `"nodeAttrs": [{"target": ["tag:prod"], "attr": ["funnel"]}],`, "", 1)
	})
	narrow := test("every device to the database", 0, pass)
	checkBaseline(t, "every device to the database", narrow, [3]runner.BaselineResult{runner.Finding, runner.Finding, runner.Clean}, runner.PathSummary{Open: 3, Expected: 1, Closed: 78, Unknown: 3})
	if c := narrow.Baseline.Checks[1]; c.Title != "Grant 1 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: db on 5432." {
		t.Errorf("every device to the database: %s", c.Title)
	}
	if err := os.WriteFile(pol, shipped, 0o600); err != nil {
		t.Fatal(err)
	}
}

// edit rewrites a project's file, and fails if that changes nothing.
func edit(t *testing.T, path string, change func(string) string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	next := change(string(b))
	if next == string(b) {
		t.Fatalf("%s has nothing to change:\n%s", path, b)
	}
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
}

// stillHolds attaches to the lab twice, as two test processes would, and
// checks the first sees the second's apply.
func stillHolds(t *testing.T, st labState) {
	t.Helper()
	ctx := context.Background()
	_, first := attach(t, st)
	_, second := attach(t, st)
	pol := []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	if _, err := first.Apply(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if err := first.StillHolds(ctx); err != nil {
		t.Fatalf("right after its own apply: %v", err)
	}
	if _, err := second.Apply(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if err := first.StillHolds(ctx); err == nil {
		t.Error("StillHolds didn't see another process's apply")
	}
}

// attach joins the lab that's up, as another process would.
func attach(t *testing.T, st labState) (*docker.Sandbox, *headscale.Lab) {
	t.Helper()
	sb, err := docker.Attach(t.Context(), st.Run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sb.Close() })
	plan := engine.LabPlan{Devices: st.Devices, LANs: st.LANs}
	if in := st.Internet; in != nil {
		at, err := engine.StandInAt(in.ExitNode, in.Range)
		if err != nil {
			t.Fatal(err)
		}
		plan.Internet = &at
	}
	lab, err := headscale.New(headscale.Config{Sandbox: sb}).Attach(t.Context(), sb.Nodes(), plan)
	if err != nil {
		t.Fatal(err)
	}
	return sb, lab
}

// openUndeclared has a device answer on a TCP port that lab.yaml doesn't
// declare, until the lab goes, and says whether another device can connect
// to it. The node agent isn't the one listening, so nothing it vouches for
// changes: this is how a listener nobody declared looks to a run.
func openUndeclared(t *testing.T, st labState, on string, port int, from string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sb, lab := attach(t, st)
	nodes := map[string]engine.Node{}
	for _, n := range lab.Nodes() {
		nodes[n.Name] = n
	}
	// It has to answer on the device itself, or not reaching it from
	// another would mean nothing.
	script := fmt.Sprintf(`nc -lk -p %[1]d -e cat >/dev/null 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do nc -z -w 1 127.0.0.1 %[1]d && exit 0; sleep 0.2; done
exit 1`, port)
	if code, err := sb.Exec(ctx, nodes[on].Sandbox, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}}); code != 0 || err != nil {
		t.Fatalf("nothing answers on %s:%d: exit %d, %v", on, port, code, err)
	}
	s, err := control.Start(ctx, sb, nodes[from].Sandbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	r, err := s.Probe(ctx, agent.ProbeSpec{Proto: "tcp", Host: nodes[on].IPv4.String(), Port: port, Timeout: agent.Duration(3 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return r.Connected
}

// checkMatrixStarts checks that a run in a terminal says on stderr that its
// matrix starts, as often as it has one. results fails on a line that
// reaches stdout.
func checkMatrixStarts(t *testing.T, what, errOut string, want int) {
	t.Helper()
	const line = "The tests are done. Checking every device against every declared port before the results: 9 paths, 5m0s at most.\n"
	if n := strings.Count(errOut, line); n != want || strings.Count(errOut, "The tests are done") != want {
		t.Errorf("%s: says %d times that the matrix starts, want %d:\n%s", what, n, want, errOut)
	}
}

func results(t *testing.T, out string) runner.Run {
	t.Helper()
	var r runner.Run
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("results: %v\n%s", err, out)
	}
	return r
}

// syncBuf is a buffer up writes to while the test reads it.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// startUp runs up in the background until its lab is up, and returns what
// stops it, as Ctrl-C does, with up's exit code.
func startUp(t *testing.T, dir string) (stop func() int, out, errOut *syncBuf) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out = &syncBuf{}
	errOut = &syncBuf{}
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"up", "--dir", dir, "--no-browser"}, out, errOut) }()
	code, stopped := 0, false
	stop = func() int {
		if !stopped {
			cancel()
			code, stopped = <-done, true
		}
		return code
	}
	t.Cleanup(func() { stop() })
	deadline := time.After(3 * time.Minute)
	for !strings.Contains(out.String(), "The lab is up") {
		select {
		case c := <-done:
			stopped, code = true, c
			t.Fatalf("up: exit %d: %s", c, errOut.String())
		case <-deadline:
			t.Fatalf("up didn't start in 3 minutes: %s", errOut.String())
		case <-time.After(200 * time.Millisecond):
		}
	}
	return stop, out, errOut
}

// engineGatewayWarning is the host-gateway warning this Docker Engine earns
// (#54, 0042): empty on Docker 28+, non-empty on older engines and Podman.
func engineGatewayWarning(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sb, err := docker.NewFor(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sb.Close() }()
	return sb.HostGatewayWarning()
}

// checkGatewayWarning checks the warning is on stderr, exactly want times,
// and never on stdout, where menus and --json results stay unchanged.
func checkGatewayWarning(t *testing.T, what, gap, stdout, stderr string, want int) {
	t.Helper()
	if gap == "" {
		if strings.Contains(stdout, "tailsuite: warning: internal lab networks") || strings.Contains(stderr, "tailsuite: warning: internal lab networks") {
			t.Errorf("%s printed a host-gateway warning on an isolated engine\nstdout: %s\nstderr: %s", what, stdout, stderr)
		}
		return
	}
	line := "tailsuite: warning: " + gap
	if got := strings.Count(stderr, line); got != want {
		t.Errorf("%s: stderr has %d host-gateway warnings, want %d\nstderr: %s", what, got, want, stderr)
	}
	if strings.Contains(stdout, line) {
		t.Errorf("%s: stdout has the host-gateway warning; it belongs on stderr:\n%s", what, stdout)
	}
}

// up --detach and --clean, and down ending a detached lab (#81).
func TestDetachAndClean(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	t.Setenv(asMain, "1") // the background process is this binary
	t.Setenv("CI", "")    // a browser is allowed, and faked: this up runs in-process
	var opened []string
	old := openBrowser
	openBrowser = func(_ context.Context, target string) error { opened = append(opened, target); return nil }
	t.Cleanup(func() { openBrowser = old })
	ctx := context.Background()
	dir := initProject(t)
	gap := engineGatewayWarning(t)
	abs, _ := projectDir(dir)
	t.Cleanup(func() {
		if st, ok, _ := readState(dir); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})

	// A leftover of this project, as a crashed up would leave, with no
	// state file pointing at it.
	left, err := docker.NewFor(ctx, projectID(abs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = left.Teardown(context.Background()); _ = left.Close() })
	if _, err := left.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "leftover"}); err != nil {
		t.Fatal(err)
	}
	// And another project's lab, which --clean must not touch.
	other, err := docker.NewFor(ctx, projectID("/elsewhere"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Teardown(context.Background()); _ = other.Close() })
	if _, err := other.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "theirs"}); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCmd(t, "up", "--dir", dir, "--detach", "--clean")
	if code != 0 || !strings.Contains(out, "The lab is up") || !strings.Contains(out, "Held by pid") {
		t.Fatalf("up --detach --clean: exit %d\n%s\n%s", code, out, errOut)
	}
	checkGatewayWarning(t, "up --detach", gap, out, errOut, 1)
	if alive, _ := runAlive(ctx, left.RunID()); alive {
		t.Error("--clean left this project's leftover")
	}
	if alive, _ := runAlive(ctx, other.RunID()); !alive {
		t.Error("--clean tore down another project's lab")
	}
	st, ok, _ := readState(dir)
	if !ok || !st.Ready || st.Holder == 0 || st.Holder == os.Getpid() {
		t.Fatalf("state after a detached up: %+v", st)
	}
	if err := syscall.Kill(st.Holder, 0); err != nil {
		t.Fatalf("the holder (pid %d) isn't running: %v", st.Holder, err)
	}
	if fi, err := os.Stat(st.Redirect); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the holder's redirect file to the UI: %v %v", fi, err)
	}
	if len(opened) != 1 || opened[0] != st.Redirect {
		t.Errorf("up --detach opened %q, want the holder's redirect file %s", opened, st.Redirect)
	}
	if !uiLink.MatchString(out) {
		t.Errorf("up --detach printed no link to the local UI:\n%s", out)
	}

	// test uses the detached lab.
	code, testOut, errOut := runCmd(t, "test", "--dir", dir, "--run", "the web tier reaches the database")
	if code != 0 || strings.Contains(errOut, "starting one") {
		t.Errorf("test on the detached lab: exit %d, %q", code, errOut)
	}
	checkGatewayWarning(t, "test on the detached lab", gap, testOut, errOut, 0)

	// A page run on the detached lab works, and the detached holder logs
	// its start and end lines with quoted names.
	base, session := uiAuth(t, out)
	const detachedTest = "the web tier reaches the database"
	code, body := uiCall(t, http.MethodPost, base, session, "/api/run", `{"after":0,"profile":"pr","test":"`+detachedTest+`"}`)
	if code != http.StatusAccepted {
		t.Fatalf("detached page run: %d %s", code, body)
	}
	if done := waitUIRunStatus(t, base, session, "done"); done.ID != 1 || done.Profile != "pr" || done.Test != detachedTest {
		t.Errorf("detached page run state = %+v", done)
	}
	holderLog, _ := os.ReadFile(logPath(dir, st.Token))
	if gap != "" && strings.Contains(string(holderLog), gap) {
		t.Errorf("the detached holder's log has the host-gateway warning; the parent prints it on stderr:\n%s", holderLog)
	}
	for _, want := range []string{
		`Starting a page run: profile "pr", test "the web tier reaches the database".`,
		`The page run ended: profile "pr", test "the web tier reaches the database": exit`,
	} {
		if !strings.Contains(string(holderLog), want) {
			t.Errorf("the detached holder's log lacks %q:\n%s", want, holderLog)
		}
	}

	// --clean over a detached lab replaces it, and the new up's output
	// is its own: the old holder, exiting, writes into its old log only.
	code, out, errOut = runCmd(t, "up", "--dir", dir, "--detach", "--clean")
	if code != 0 || strings.Contains(out, st.Run) || strings.ContainsRune(out, 0) {
		t.Fatalf("a second up --detach --clean: exit %d\n%q\n%s", code, out, errOut)
	}
	checkGatewayWarning(t, "a second up --detach", gap, out, errOut, 1)
	waitExit(t, st.Holder)
	if alive, _ := runAlive(ctx, st.Run); alive {
		t.Error("--clean left the earlier detached lab")
	}
	st, _, _ = readState(dir)

	// down ends it, and the holder notices and exits.
	if code, _, errOut := runCmd(t, "down", "--dir", dir); code != 0 {
		t.Fatalf("down: exit %d: %s", code, errOut)
	}
	waitExit(t, st.Holder)
	if alive, _ := runAlive(ctx, st.Run); alive {
		t.Error("the detached lab is still up after down")
	}
	if log, _ := os.ReadFile(logPath(dir, st.Token)); !strings.Contains(string(log), "torn down from elsewhere") {
		t.Errorf("the holder's log:\n%s", log)
	}

	// lab.yaml's up: section sets the default.
	lab := filepath.Join(dir, "lab.yaml")
	b, _ := os.ReadFile(lab)
	if err := os.WriteFile(lab, append(b, []byte("up: { detach: true }\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	// ...and --no-redirect-file opens the link itself, with no redirect file.
	code, out, errOut = runCmd(t, "up", "--dir", dir, "--no-redirect-file")
	if code != 0 || !strings.Contains(out, "Held by pid") {
		t.Fatalf("up with up.detach in lab.yaml: exit %d\n%s\n%s", code, out, errOut)
	}
	checkGatewayWarning(t, "up with up.detach in lab.yaml", gap, out, errOut, 1)
	st2, _, _ := readState(dir)
	if last := opened[len(opened)-1]; !uiLink.MatchString(last) || st2.Redirect != "" {
		t.Errorf("detached --no-redirect-file: opened %q, redirect %q", last, st2.Redirect)
	}
	if code, _, errOut := runCmd(t, "down", "--dir", dir); code != 0 {
		t.Fatalf("down: exit %d: %s", code, errOut)
	}
	waitExit(t, st2.Holder)
}

// waitExit waits for a holder to exit, for at most twice its poll and a
// teardown's bound.
func waitExit(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2*holdPoll + time.Minute)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("the holder (pid %d) didn't exit after down", pid)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var uiHTTP = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

// uiAuth trades up's one-time link for a session, as the page does.
func uiAuth(t *testing.T, upOut string) (base, session string) {
	t.Helper()
	link := uiLink.FindString(upOut)
	if link == "" {
		t.Fatalf("up printed no link to the local UI:\n%s", upOut)
	}
	var secret string
	base, secret, _ = strings.Cut(link, "/#")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", base)
	req.Header.Set("X-Tailsuite-Link", secret)
	res, err := uiHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Session string }
	_ = json.NewDecoder(res.Body).Decode(&out)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || out.Session == "" {
		t.Fatalf("trading up's link: %d", res.StatusCode)
	}
	return base, out.Session
}

// uiCall sends one authenticated API request.
func uiCall(t *testing.T, method, base, session, path, body string) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", base)
	req.Header.Set("X-Tailsuite-Session", session)
	req.Header.Set("Content-Type", "application/json")
	res, err := uiHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// uiEvent reads the stream until the named event and returns its data.
func uiEvent(t *testing.T, base, session, want string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/events", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Tailsuite-Session", session)
	res, err := uiHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	event := ""
	for sc.Scan() {
		line := sc.Text()
		if e, ok := strings.CutPrefix(line, "event: "); ok {
			event = e
		}
		if d, ok := strings.CutPrefix(line, "data: "); ok && event == want {
			return []byte(d)
		}
	}
	t.Fatalf("the stream ended before a %s event: %v", want, sc.Err())
	return nil
}

func uiRunState(t *testing.T, base, session string) ui.RunState {
	t.Helper()
	var st ui.RunState
	if err := json.Unmarshal(uiEvent(t, base, session, "run"), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func waitUIRunStatus(t *testing.T, base, session, want string) ui.RunState {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	var st ui.RunState
	for {
		st = uiRunState(t, base, session)
		if st.Status == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("page run status %q, want %q: %+v", st.Status, want, st)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func uiView(t *testing.T, base, session string) ui.View {
	t.Helper()
	var v ui.View
	if err := json.Unmarshal(uiEvent(t, base, session, "view"), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func savedResults(t *testing.T, dir string) runner.Run {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, stateDir, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r runner.Run
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// waitGoroutinesAtMost waits briefly for run cleanup to settle, then
// fails if the process still holds more than atMost goroutines.
func waitGoroutinesAtMost(t *testing.T, atMost int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		n := runtime.NumGoroutine()
		if n <= atMost {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines settled at %d after page runs, want at most %d", n, atMost)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// openSocketFDs counts this process's open socket file descriptors,
// including Docker client connections, which live on the same socket.
// It returns -1 where /proc isn't available.
func openSocketFDs() int {
	if runtime.GOOS != "linux" {
		return -1
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	count := 0
	for _, e := range fds {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(target, "socket:[") {
			count++
		}
	}
	return count
}

// waitSocketFDsAtMost waits briefly for closed connections and streams to
// drop, then fails if the process holds more sockets than atMost.
func waitSocketFDsAtMost(t *testing.T, atMost int) {
	t.Helper()
	if atMost < 0 {
		return
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := openSocketFDs()
		if n <= atMost {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sockets settled at %d after page runs, want at most %d", n, atMost)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func dockerRuns(t *testing.T) []string {
	t.Helper()
	ctx := context.Background()
	cli, err := docker.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	runs, err := docker.Runs(ctx, cli)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(runs)
	return runs
}

// checkUI trades up's one-time link for a session, as the page does, and
// reads the stream: the view of the lab, then the last run's results. It
// returns the link's base and session for the page-run calls.
func checkUI(t *testing.T, upOut string) (base, session string) {
	t.Helper()
	base, session = uiAuth(t, upOut)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Tailsuite-Session", session)
	res, err := uiHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var event string
	seen := map[string]string{}
	for sc.Scan() && len(seen) < 3 {
		line := sc.Text()
		if e, ok := strings.CutPrefix(line, "event: "); ok {
			event = e
		}
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			seen[event] = d
		}
	}
	if !strings.Contains(seen["view"], `"laptop"`) || !strings.Contains(seen["run"], `"idle"`) || !strings.Contains(seen["results"], `"summary"`) {
		t.Errorf("the UI's stream: view %.80q, run %.80q, results %.80q", seen["view"], seen["run"], seen["results"])
	}
	return base, session
}
