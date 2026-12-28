//go:build journey

package journey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

var (
	uiLinkRE = regexp.MustCompile(`http://127\.0\.0\.1:[0-9]+/#[A-Za-z0-9_-]+`)
	runIDRE  = regexp.MustCompile(`^[0-9a-f]{8}$`)
	// saidRunRE is the run ID in what a command says when it starts a lab.
	saidRunRE = regexp.MustCompile(`\(run ([0-9a-f]{8})\)`)
)

// templatePaths are the startup template's open paths, of nine: engineers
// to the web tier, and the web tier to the database.
var templatePaths = []string{"bobs-laptop > server:80", "laptop > server:80", "server > db:5432"}

// wideOpenPaths are the wide-open template's open paths: all nine. It has
// the startup template's devices and ports, and a policy that allows all.
var wideOpenPaths = []string{
	"bobs-laptop > db:5432", "bobs-laptop > server:80", "bobs-laptop > server:9000",
	"db > server:80", "db > server:9000",
	"laptop > db:5432", "laptop > server:80", "laptop > server:9000",
	"server > db:5432",
}

// templateLines and wideOpenLines are what a run says first on each template,
// on either engine (decision 0050).
var (
	templateLines = [3]string{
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

// checkHeadline checks a run's three lines, and that they go first: it's for
// runs where no test failed.
func checkHeadline(r runner.Run, want [3]string) error {
	h := r.Headline
	if h == nil {
		return errors.New("the run has no headline")
	}
	if got := [3]string{h.Title, h.Detail, h.Policy}; got != want || !h.Leads {
		return fmt.Errorf("the headline is %q (first: %v), want %q, first", got, h.Leads, want)
	}
	return nil
}

// checkBaseline checks what the baseline pack says of a template (0053): the
// results of its three checks, and its paths to an admin port.
func checkBaseline(r runner.Run, want [3]runner.BaselineResult, paths runner.PathSummary) error {
	if r.Baseline == nil || len(r.Baseline.Checks) != 3 {
		return fmt.Errorf("the baseline is %+v, want three checks", r.Baseline)
	}
	c := r.Baseline.Checks
	if got := [3]runner.BaselineResult{c[0].Result, c[1].Result, c[2].Result}; got != want {
		return fmt.Errorf("the baseline says %v, want %v: %q, %q, %q", got, want, c[0].Title, c[1].Title, c[2].Title)
	}
	if c[0].Summary == nil || *c[0].Summary != paths {
		return fmt.Errorf("the baseline's paths to an admin port are %+v, want %+v: %s", c[0].Summary, paths, c[0].Reason)
	}
	return nil
}

// openPaths lists a full run's open paths, sorted. A cell for each declared
// path must be there, and settled one way or the other.
func openPaths(r runner.Run) ([]string, error) {
	if r.Matrix == nil || r.Matrix.Summary == nil {
		return nil, fmt.Errorf("the run has no matrix: %+v", r.Matrix)
	}
	if len(r.Matrix.Cells) != 9 || r.Matrix.Summary.Unknown != 0 {
		return nil, fmt.Errorf("the matrix has %d cells, want 9 with none unknown: %+v", len(r.Matrix.Cells), r.Matrix.Cells)
	}
	var open []string
	for _, c := range r.Matrix.Cells {
		if c.State == runner.CellOpen {
			open = append(open, fmt.Sprintf("%s > %s:%d", c.From, c.To, c.Port))
		}
	}
	slices.Sort(open)
	return open, nil
}

// TestUserJourney is the built-artifact user journey (issue #13, decision
// 0046). It runs only with `-tags journey` and TAILSUITE_BIN set by
// scripts/journey.sh to the checksum-verified GoReleaser snapshot binary.
func TestUserJourney(t *testing.T) {
	bin := os.Getenv("TAILSUITE_BIN")
	if bin == "" {
		t.Fatal("TAILSUITE_BIN is not set; run scripts/journey.sh (never go run or a checkout build)")
	}
	if fi, err := os.Stat(bin); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		t.Fatalf("TAILSUITE_BIN %s isn't an executable file: %v", bin, err)
	}
	root := os.Getenv("TAILSUITE_REPO_ROOT")
	if root == "" {
		root, _ = filepath.Abs(filepath.Join("..", ".."))
	}
	engineName := os.Getenv("TAILSUITE_ENGINE")
	if engineName == "" {
		engineName = "headscale"
	}
	reportDir := os.Getenv("TAILSUITE_JOURNEY_REPORT_DIR")
	if reportDir == "" {
		reportDir = filepath.Join(root, ".tmp", "journey")
	}
	work, err := os.MkdirTemp(tempBase(), "tailsuite-journey.XXXXXX")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })

	q, err := LoadQuarantine(filepath.Join(root, "tests", "quarantine.yaml"))
	if err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if err := q.Validate(RequiredStepNames()); err != nil {
		t.Fatalf("quarantine: %v", err)
	}

	// Snapshot the runs that existed before this journey so local cleanup
	// can remove only the labs this journey starts, never another project's.
	baselineRuns := map[string]bool{}
	if bctx, bcancel := context.WithTimeout(context.Background(), 30*time.Second); true {
		if cli, err := docker.Connect(bctx); err == nil {
			if runs, err := docker.Runs(bctx, cli); err == nil {
				for _, id := range runs {
					baselineRuns[id] = true
				}
			}
			_ = cli.Close()
		}
		bcancel()
	}

	var (
		mu       sync.Mutex
		projects []string
		runIDs   []string
		link     string
		runID    string
		baseline runner.Run
		project  string
	)
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			mu.Lock()
			dirs := slices.Clone(projects)
			ids := slices.Clone(runIDs)
			mu.Unlock()
			for _, d := range dirs {
				_, _ = runBin(ctx, bin, d, 2*time.Minute, "down", "--dir", d)
			}
			// In CI the runner is dedicated, so down --all follows the
			// plan's backstop and also cleans an interrupted fresh/changed
			// own lab. Locally remove only runs that weren't here before.
			if os.Getenv("CI") != "" {
				_, _ = runBin(ctx, bin, root, 2*time.Minute, "down", "--all")
			} else if cli, err := docker.Connect(ctx); err == nil {
				if runs, err := docker.Runs(ctx, cli); err == nil {
					for _, id := range runs {
						if !baselineRuns[id] {
							_, _ = runBin(ctx, bin, root, 2*time.Minute, "down", "--run", id)
						}
					}
				}
				_ = cli.Close()
			}
			for _, id := range ids {
				if c, n, err := dockerResources(ctx, id); err == nil && (c > 0 || n > 0) {
					_, _ = runBin(ctx, bin, root, 2*time.Minute, "down", "--all")
					break
				}
			}
		})
	}
	t.Cleanup(cleanup)

	done := make(chan struct{})
	defer close(done)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			cleanup()
			_, _ = fmt.Fprintf(os.Stderr, "tailsuite journey interrupted by %s; cleaned up\n", sig)
			os.Exit(130)
		case <-done:
		}
	}()

	registerProject := func(dir string) {
		mu.Lock()
		projects = append(projects, dir)
		mu.Unlock()
	}
	registerRun := func(id string) {
		mu.Lock()
		runIDs = append(runIDs, id)
		mu.Unlock()
	}

	requireOK := func(res cmdResult, what string) error {
		if res.code != 0 {
			return fmt.Errorf("%s: exit %d\nstdout:\n%s\nstderr:\n%s", what, res.code, res.stdout, res.stderr)
		}
		return nil
	}
	parseRun := func(out string, what string) (runner.Run, error) {
		var r runner.Run
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			return runner.Run{}, fmt.Errorf("%s: parsed test --json: %v\nstdout:\n%s", what, err, out)
		}
		return r, nil
	}
	findTest := func(r runner.Run, name string) (runner.TestResult, bool) {
		for _, tr := range r.Tests {
			if tr.Name == name {
				return tr, true
			}
		}
		return runner.TestResult{}, false
	}

	steps := []RequiredRun{
		{
			Name: "init_template",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				project = filepath.Join(work, "project")
				registerProject(project)
				res, err := runBin(ctx, bin, root, time.Minute, "init", "--template", "startup", project)
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "init --template startup"); err != nil {
					return "", nil, err
				}
				for _, rel := range []string{
					"policy.hujson", "lab.yaml", "tests/startup.yaml",
					"tofu/" + tofu.ModuleFile, "tofu/" + tofu.ValuesFile,
				} {
					if _, err := os.Stat(filepath.Join(project, rel)); err != nil {
						return "", nil, fmt.Errorf("init didn't write %s: %w", rel, err)
					}
				}
				return "wrote policy.hujson, lab.yaml, tests/startup.yaml and tofu/", json.RawMessage(`{"project":"init --template startup"}`), nil
			},
		},
		{
			Name: "up_detach",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				res, err := runBin(ctx, bin, project, 8*time.Minute, "up", "--dir", project, "--engine", engineName, "--detach", "--no-browser", "--no-redirect-file")
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "up --detach"); err != nil {
					return "", nil, err
				}
				st, err := readJourneyState(project)
				if err != nil {
					return "", nil, fmt.Errorf("reading .tailsuite/lab.json: %w", err)
				}
				if !runIDRE.MatchString(st.Run) {
					return "", nil, fmt.Errorf("lab.json run ID %q isn't 8 lowercase hex digits", st.Run)
				}
				runID = st.Run
				registerRun(runID)
				l := uiLinkRE.FindString(res.stdout)
				if l == "" {
					return "", nil, errors.New("up printed no local UI link")
				}
				link = l
				ev, _ := json.Marshal(map[string]string{"run": runID, "ui": linkBase(l)})
				return fmt.Sprintf("lab run %s up; local UI link printed", runID), ev, nil
			},
		},
		{
			Name: "test_json",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				res, err := runBin(ctx, bin, project, 8*time.Minute, "test", "--dir", project, "--engine", engineName, "--json")
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "test --json on the lab up"); err != nil {
					return "", nil, err
				}
				baseline, err = parseRun(res.stdout, "test --json on the lab up")
				if err != nil {
					return "", nil, err
				}
				if len(baseline.Tests) == 0 {
					return "", nil, errors.New("test --json ran no tests")
				}
				if baseline.Summary.Fail != 0 || baseline.Summary.Pass == 0 {
					return "", nil, fmt.Errorf("template suite summary = %+v, want Pass>0 and Fail==0", baseline.Summary)
				}
				if baseline.Summary.Unknown == 0 && baseline.Summary.Refused == 0 {
					return "", nil, fmt.Errorf("template suite had no UNKNOWN/REFUSED to record: %+v", baseline.Summary)
				}
				type unproven struct {
					Name   string        `json:"name"`
					Result runner.Result `json:"result"`
					Cause  string        `json:"cause,omitempty"`
					Reason string        `json:"reason,omitempty"`
				}
				var un []unproven
				for _, tr := range baseline.Tests {
					if tr.Result == runner.Unknown || tr.Result == runner.Refused {
						un = append(un, unproven{Name: tr.Name, Result: tr.Result, Cause: tr.Cause, Reason: tr.Reason})
					}
				}
				paths, err := openPaths(baseline)
				if err != nil {
					return "", nil, err
				}
				if !slices.Equal(paths, templatePaths) {
					return "", nil, fmt.Errorf("the template's open paths are %q, want %q (matrix %+v)", paths, templatePaths, *baseline.Matrix.Summary)
				}
				if err := checkHeadline(baseline, templateLines); err != nil {
					return "", nil, err
				}
				// Both engines leave the IP set's grant out, so neither can
				// judge a closed path from bobs-laptop.
				if err := checkBaseline(baseline, [3]runner.BaselineResult{runner.BaselineRefused, runner.Clean, runner.Clean},
					runner.PathSummary{Open: 1, Expected: 1, Closed: 62, Refused: 21}); err != nil {
					return "", nil, err
				}
				ev, _ := json.Marshal(map[string]any{
					"summary":  baseline.Summary,
					"exit":     baseline.Exit,
					"unproven": un,
					"matrix":   baseline.Matrix.Summary,
					"headline": baseline.Headline,
					"baseline": baseline.Baseline.Summary,
				})
				return fmt.Sprintf("exit 0, %d passed, %d failed, %d unknown, %d refused recorded; %d of %d paths open",
					baseline.Summary.Pass, baseline.Summary.Fail, baseline.Summary.Unknown, baseline.Summary.Refused, len(paths), len(baseline.Matrix.Cells)), ev, nil
			},
		},
		{
			Name: "ui_link_serves_page",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				if link == "" {
					return "", nil, errors.New("no UI link from up")
				}
				base, secret, ok := strings.Cut(link, "/#")
				if !ok || secret == "" {
					return "", nil, errors.New("UI link has no one-time secret")
				}
				hc := &http.Client{Timeout: 10 * time.Second}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
				if err != nil {
					return "", nil, err
				}
				resp, err := hc.Do(req)
				if err != nil {
					return "", nil, fmt.Errorf("fetching local UI page: %w", err)
				}
				body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				_ = resp.Body.Close()
				if rerr != nil {
					return "", nil, rerr
				}
				if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(body)), "<html") || !strings.Contains(string(body), "tailsuite") {
					return "", nil, fmt.Errorf("local UI page status %d, body missing tailsuite HTML", resp.StatusCode)
				}
				req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/session", nil)
				if err != nil {
					return "", nil, err
				}
				req.Header.Set("Origin", base)
				req.Header.Set("X-Tailsuite-Link", secret)
				resp, err = hc.Do(req)
				if err != nil {
					return "", nil, fmt.Errorf("trading UI one-time link: %w", err)
				}
				var sess struct {
					Session string `json:"session"`
				}
				derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&sess)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || derr != nil || sess.Session == "" {
					return "", nil, fmt.Errorf("trading UI link: status %d: %v", resp.StatusCode, derr)
				}
				return "local UI served the page and traded its one-time link", json.RawMessage(`{"status":200}`), nil
			},
		},
		{
			Name: "export_tofu_roundtrip",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				fresh := filepath.Join(work, "fresh")
				if err := copyProjectInputs(project, fresh); err != nil {
					return "", nil, err
				}
				if entries, err := os.ReadDir(fresh); err != nil {
					return "", nil, err
				} else {
					var names []string
					for _, e := range entries {
						names = append(names, e.Name())
					}
					slices.Sort(names)
					if !slices.Equal(names, []string{"lab.yaml", "policy.hujson", "tests"}) {
						return "", nil, fmt.Errorf("fresh folder has %v, want only policy.hujson, lab.yaml and tests/", names)
					}
				}
				res, err := runBin(ctx, bin, root, time.Minute, "export", "tofu", "--dir", project, fresh)
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "export tofu"); err != nil {
					return "", nil, err
				}
				for _, rel := range []string{"tofu/" + tofu.ModuleFile, "tofu/" + tofu.ValuesFile} {
					if _, err := os.Stat(filepath.Join(fresh, rel)); err != nil {
						return "", nil, fmt.Errorf("export didn't write %s: %w", rel, err)
					}
				}
				if _, err := os.Stat(filepath.Join(fresh, ".tailsuite")); !errors.Is(err, fs.ErrNotExist) {
					return "", nil, fmt.Errorf("export left .tailsuite/ in the fresh project: %v", err)
				}
				res, err = runBin(ctx, bin, fresh, 8*time.Minute, "test", "--dir", fresh, "--engine", engineName, "--json")
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "test --json on the fresh exported project"); err != nil {
					return "", nil, err
				}
				got, err := parseRun(res.stdout, "test --json on the fresh exported project")
				if err != nil {
					return "", nil, err
				}
				if len(got.Tests) == 0 {
					return "", nil, errors.New("fresh project test ran no tests; Compare would be vacuous")
				}
				if diffs := runner.Compare(&baseline, &got); len(diffs) > 0 {
					return "", nil, fmt.Errorf("fresh exported project results differ from baseline:\n%s", strings.Join(diffs, "\n"))
				}
				if _, err := os.Stat(filepath.Join(fresh, ".tailsuite", "lab.json")); !errors.Is(err, fs.ErrNotExist) {
					return "", nil, fmt.Errorf("fresh project's own lab left lab.json: %v", err)
				}
				ev, _ := json.Marshal(map[string]any{"summary": got.Summary, "tests": len(got.Tests)})
				return fmt.Sprintf("exported tofu, ran %d tests in fresh project, runner.Compare agreed", len(got.Tests)), ev, nil
			},
		},
		{
			Name: "scripted_change_detected",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				changed := filepath.Join(work, "changed")
				if err := copyTreeExcept(work+"/fresh", changed, ".tailsuite"); err != nil {
					return "", nil, err
				}
				if err := applyScriptedChange(filepath.Join(root, "tests", "journey", "scripted-change.json"), changed); err != nil {
					return "", nil, err
				}
				res, err := runBin(ctx, bin, changed, 8*time.Minute, "test", "--dir", changed, "--engine", engineName, "--json")
				if err != nil {
					return "", nil, err
				}
				if res.code != 1 {
					return "", nil, fmt.Errorf("scripted change: test --json exit %d, want 1\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
				}
				r, err := parseRun(res.stdout, "scripted change test --json")
				if err != nil {
					return "", nil, err
				}
				if r.Summary.Fail == 0 {
					return "", nil, fmt.Errorf("scripted change: no FAIL in structured results: %+v", r.Summary)
				}
				const denyTest = "laptops can't reach the database"
				tr, ok := findTest(r, denyTest)
				if !ok {
					return "", nil, fmt.Errorf("scripted change: no result for %q", denyTest)
				}
				if tr.Result != runner.Fail {
					return "", nil, fmt.Errorf("scripted change: %q result %s, want FAIL", denyTest, tr.Result)
				}
				var fails []string
				for _, x := range r.Tests {
					if x.Result == runner.Fail {
						fails = append(fails, x.Name)
					}
				}
				if _, err := os.Stat(filepath.Join(changed, ".tailsuite", "lab.json")); !errors.Is(err, fs.ErrNotExist) {
					return "", nil, fmt.Errorf("scripted change's own lab left lab.json: %v", err)
				}
				// The change opens one path, and the matrix shows it.
				paths, err := openPaths(r)
				if err != nil {
					return "", nil, err
				}
				const opened = "laptop > db:5432"
				if want := slices.Sorted(slices.Values(append([]string{opened}, templatePaths...))); !slices.Equal(paths, want) {
					return "", nil, fmt.Errorf("scripted change: open paths are %q, want %q", paths, want)
				}
				ev, _ := json.Marshal(map[string]any{"exit": r.Exit, "summary": r.Summary, "failedTests": fails, "matrix": r.Matrix.Summary, "opened": opened})
				return fmt.Sprintf("exit 1; deny test %q FAIL; failed tests: %s; %s is now open", denyTest, strings.Join(fails, ", "), opened), ev, nil
			},
		},
		{
			Name: "blast_radius_diff",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				// The exported project in a folder of a repository, committed,
				// and then the scripted change, not committed.
				repo := filepath.Join(work, "repo")
				net := filepath.Join(repo, "net")
				if err := copyTreeExcept(filepath.Join(work, "fresh"), net, ".tailsuite"); err != nil {
					return "", nil, err
				}
				for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "synthetic"}} {
					if _, err := journeyGit(ctx, repo, args...); err != nil {
						return "", nil, err
					}
				}
				if err := applyScriptedChange(filepath.Join(root, "tests", "journey", "scripted-change.json"), net); err != nil {
					return "", nil, err
				}
				before, err := journeyGit(ctx, repo, "status", "--porcelain", "--ignored")
				if err != nil {
					return "", nil, err
				}
				res, err := runBin(ctx, bin, net, 12*time.Minute, "diff", "--dir", net, "--base", "HEAD", "--engine", engineName, "--json")
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "diff --base HEAD --json"); err != nil {
					return "", nil, err
				}
				var d runner.Diff
				if err := json.Unmarshal([]byte(res.stdout), &d); err != nil {
					return "", nil, fmt.Errorf("parsed diff --json: %v\nstdout:\n%s", err, res.stdout)
				}
				if err := checkDiff(d); err != nil {
					return "", nil, fmt.Errorf("diff --json: %w\nstdout:\n%s", err, res.stdout)
				}
				after, err := journeyGit(ctx, repo, "status", "--porcelain", "--ignored")
				if err != nil {
					return "", nil, err
				}
				if after != before {
					return "", nil, fmt.Errorf("diff changed git status from\n%s\nto\n%s", before, after)
				}
				runs := saidRunRE.FindAllStringSubmatch(res.stderr, -1)
				if len(runs) != 2 {
					return "", nil, fmt.Errorf("diff started %d labs, want 2\nstderr:\n%s", len(runs), res.stderr)
				}
				for _, r := range runs {
					c, n, err := dockerResources(ctx, r[1])
					if err != nil {
						return "", nil, fmt.Errorf("checking Docker leftovers for run %s: %w", r[1], err)
					}
					if c != 0 || n != 0 {
						return "", nil, fmt.Errorf("diff's run %s left %d container(s) and %d network(s) on Docker", r[1], c, n)
					}
				}
				ev, _ := json.Marshal(map[string]any{"title": d.Title, "summary": d.Summary})
				return "exit 0; " + d.Title, ev, nil
			},
		},
		{
			Name: "wide_open_template",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				const what = "test --json --strict on the wide-open template"
				open := filepath.Join(work, "wide-open")
				registerProject(open)
				res, err := runBin(ctx, bin, root, time.Minute, "init", "--template", "wide-open", open)
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "init --template wide-open"); err != nil {
					return "", nil, err
				}
				res, err = runBin(ctx, bin, open, 8*time.Minute, "test", "--dir", open, "--engine", engineName, "--json", "--strict")
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, what); err != nil {
					return "", nil, err
				}
				r, err := parseRun(res.stdout, what)
				if err != nil {
					return "", nil, err
				}
				if want := (runner.Summary{Pass: 2}); r.Summary != want {
					return "", nil, fmt.Errorf("%s: summary = %+v, want %+v", what, r.Summary, want)
				}
				paths, err := openPaths(r)
				if err != nil {
					return "", nil, err
				}
				if !slices.Equal(paths, wideOpenPaths) {
					return "", nil, fmt.Errorf("%s: open paths are %q, want %q (matrix %+v)", what, paths, wideOpenPaths, *r.Matrix.Summary)
				}
				if err := checkHeadline(r, wideOpenLines); err != nil {
					return "", nil, fmt.Errorf("%s: %w", what, err)
				}
				if err := checkBaseline(r, [3]runner.BaselineResult{runner.Finding, runner.Finding, runner.Clean}, runner.PathSummary{Open: 84, Expected: 1}); err != nil {
					return "", nil, fmt.Errorf("%s: %w", what, err)
				}
				if _, err := os.Stat(filepath.Join(open, ".tailsuite", "lab.json")); !errors.Is(err, fs.ErrNotExist) {
					return "", nil, fmt.Errorf("%s: its own lab left lab.json: %v", what, err)
				}
				ev, _ := json.Marshal(map[string]any{"summary": r.Summary, "exit": r.Exit, "matrix": r.Matrix.Summary, "headline": r.Headline, "baseline": r.Baseline.Summary})
				return fmt.Sprintf("exit 0 under --strict, %d passed; %d of %d paths open", r.Summary.Pass, len(paths), len(r.Matrix.Cells)), ev, nil
			},
		},
		{
			Name: "teardown",
			Run: func(ctx context.Context) (string, json.RawMessage, error) {
				res, err := runBin(ctx, bin, project, 2*time.Minute, "down", "--dir", project)
				if err != nil {
					return "", nil, err
				}
				if err := requireOK(res, "down"); err != nil {
					return "", nil, err
				}
				if _, err := os.Stat(filepath.Join(project, ".tailsuite", "lab.json")); !errors.Is(err, fs.ErrNotExist) {
					return "", nil, fmt.Errorf("down left .tailsuite/lab.json: %v", err)
				}
				c, n, err := dockerResources(ctx, runID)
				if err != nil {
					return "", nil, fmt.Errorf("checking Docker leftovers for run %s: %w", runID, err)
				}
				if c != 0 || n != 0 {
					return "", nil, fmt.Errorf("run %s left %d container(s) and %d network(s) labelled on Docker", runID, c, n)
				}
				return "down exited 0, lab.json gone, no labelled containers or networks remain", json.RawMessage(`{"leftoverContainers":0,"leftoverNetworks":0}`), nil
			},
		},
	}

	probe := func(ctx context.Context, command string) (bool, string, error) {
		return ProbeUnknownCommand(ctx, bin, command)
	}
	rep := Execute(context.Background(), ExecuteOptions{
		Engine:     engineName,
		Steps:      steps,
		Quarantine: q,
		Probe:      probe,
	})

	var recordErr error
	if os.Getenv("TAILSUITE_RECORD_FIXTURES") == "1" {
		creds := tailscale.OAuthClient{
			ID:     os.Getenv("TAILSCALE_OAUTH_CLIENT_ID"),
			Secret: os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET"),
		}
		if creds.ID == "" || creds.Secret == "" {
			recordErr = errors.New("recording fixtures needs TAILSCALE_OAUTH_CLIENT_ID/SECRET")
		} else if engineName != tailscale.Name {
			recordErr = fmt.Errorf("recording fixtures is for --engine tailscale, not %s", engineName)
		} else {
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			_, recordErr = RecordAPI(rctx, creds, "", filepath.Join(root, FixtureRelDir), reportDir)
			cancel()
		}
		if recordErr != nil {
			rep.AddRecordingResult(StatusFail, "sanitized fixture recording did not match the committed fixture", recordErr)
		} else {
			rep.AddRecordingResult(StatusPass, "sanitized fixture matches the committed fixture", nil)
		}
	}

	if err := WriteArtifacts(reportDir, rep); err != nil {
		t.Fatalf("writing journey artifacts: %v", err)
	}
	if recordErr != nil {
		t.Fatalf("fixture recording: %v (artifacts in %s)", recordErr, reportDir)
	}
	if !rep.OK {
		t.Fatalf("user journey failed: %s\n%s\nartifacts: %s", rep.SummaryLine, rep.Error, reportDir)
	}
	t.Logf("user journey: %s (engine %s)", rep.SummaryLine, engineName)
}

type cmdResult struct {
	stdout string
	stderr string
	code   int
}

func tempBase() string {
	if v := os.Getenv("RUNNER_TEMP"); v != "" {
		return v
	}
	return "/var/tmp"
}

func runBin(ctx context.Context, bin, dir string, timeout time.Duration, args ...string) (cmdResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: TAILSUITE_BIN is the verified built artifact; fixed journey arguments
	cmd.Dir = dir
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	res := cmdResult{stdout: out.String(), stderr: errOut.String()}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("command timed out or cancelled: %w", ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.code = ee.ExitCode()
		return res, nil
	}
	return res, err
}

type journeyLabState struct {
	Run string `json:"run"`
}

func readJourneyState(dir string) (journeyLabState, error) {
	b, err := os.ReadFile(filepath.Join(dir, ".tailsuite", "lab.json"))
	if err != nil {
		return journeyLabState{}, err
	}
	var st journeyLabState
	if err := json.Unmarshal(b, &st); err != nil {
		return journeyLabState{}, err
	}
	return st, nil
}

func linkBase(link string) string {
	base, _, _ := strings.Cut(link, "/#")
	return base
}

// checkDiff checks what diff says of the scripted change to the startup
// template: Alice's laptop now reaches the database. The two paths the IP
// set's rule may touch are never proven closed (#144), so they're listed
// apart, on either engine.
func checkDiff(d runner.Diff) error {
	const title = "1 path opens, 0 close, 6 unchanged, 2 couldn't be compared"
	if want := (runner.DiffSummary{Opens: 1, Unchanged: 6, NotCompared: 2}); d.Title != title || d.Summary != want {
		return fmt.Errorf("the title is %q with %+v, want %q with %+v", d.Title, d.Summary, title, want)
	}
	want := map[string]runner.Change{
		"laptop > db:5432":          runner.ChangeOpens,
		"bobs-laptop > db:5432":     runner.ChangeNotCompared,
		"bobs-laptop > server:9000": runner.ChangeNotCompared,
	}
	for _, p := range d.Paths {
		name := fmt.Sprintf("%s > %s:%d", p.From, p.To, p.Port)
		w, listed := want[name]
		if !listed {
			w = runner.ChangeNone
		}
		if p.Change != w || p.Base == nil || p.Now == nil {
			return fmt.Errorf("%s is %s, want %s", name, p.Change, w)
		}
		if w == runner.ChangeNotCompared && (p.Base.State != runner.CellRefused || p.Now.State != runner.CellRefused) {
			return fmt.Errorf("%s is %s in the base and %s now, want REFUSED in both", name, p.Base.State, p.Now.State)
		}
		delete(want, name)
	}
	if len(want) != 0 || len(d.Paths) != 9 {
		return fmt.Errorf("%d paths, want 9, and these are missing: %v", len(d.Paths), want)
	}
	return nil
}

// journeyGit runs git with a synthetic identity, and none of the user's own
// config.
func journeyGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.com"}, args...)...) //nolint:gosec // G204: fixed journey arguments
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %q: %w\n%s", args, err, out)
	}
	return string(out), nil
}

func copyProjectInputs(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"policy.hujson", "lab.yaml"} {
		if err := copyFile(filepath.Join(src, name), filepath.Join(dst, name)); err != nil {
			return err
		}
	}
	return copyDir(filepath.Join(src, "tests"), filepath.Join(dst, "tests"))
}

func copyTreeExcept(src, dst, skip string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		if d.IsDir() && d.Name() == skip {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(p, target)
	})
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return copyFile(p, target)
	})
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}

func applyScriptedChange(patchPath, dir string) error {
	b, err := os.ReadFile(patchPath)
	if err != nil {
		return err
	}
	var patch struct {
		File   string `json:"file"`
		Anchor string `json:"anchor"`
		Insert string `json:"insert"`
	}
	if err := json.Unmarshal(b, &patch); err != nil {
		return fmt.Errorf("%s: %w", patchPath, err)
	}
	if patch.File == "" || patch.Anchor == "" || patch.Insert == "" {
		return fmt.Errorf("%s: incomplete scripted change", patchPath)
	}
	p := filepath.Join(dir, patch.File)
	cur, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if n := strings.Count(string(cur), patch.Anchor); n != 1 {
		return fmt.Errorf("scripted change anchor appears %d times in %s, want 1", n, patch.File)
	}
	next := strings.Replace(string(cur), patch.Anchor, patch.Anchor+patch.Insert, 1)
	return os.WriteFile(p, []byte(next), 0o644)
}

func dockerResources(ctx context.Context, runID string) (containers, networks int, err error) {
	cli, err := docker.Connect(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = cli.Close() }()
	filter := client.Filters{}.Add("label", sandbox.LabelRun+"="+runID)
	cs, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filter})
	if err != nil {
		return 0, 0, err
	}
	ns, err := cli.NetworkList(ctx, client.NetworkListOptions{Filters: filter})
	if err != nil {
		return 0, 0, err
	}
	return len(cs.Items), len(ns.Items), nil
}
