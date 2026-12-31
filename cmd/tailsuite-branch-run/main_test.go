package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	branch = "181/a#b" // a slash stays in the path and a # is escaped
	sha    = "1111111111111111111111111111111111111111"
	other  = "2222222222222222222222222222222222222222"
	ourRun = 900
)

// obj is a JSON object, with GitHub's own field names rather than the
// program's, so that a misspelt one there is noticed.
type obj = map[string]any

func aRun(id int, status, conclusion string) obj {
	return obj{
		"id": id, "status": status, "conclusion": conclusion, "event": "pull_request",
		"path": ".github/workflows/x.yml", "head_sha": sha, "head_branch": "some-branch",
	}
}

// world is a checkout and a GitHub that answers from memory. Any request it
// doesn't expect fails the test, so a test that passes also shows that nothing
// was approved, and that no run was cancelled but its own.
type world struct {
	t *testing.T

	dirty          string
	gitErr, vetErr error
	duringVet      func()

	tip    string // the branch's commit on GitHub, or empty if it isn't there
	behind int    // the commits of main it lacks
	runs   map[string][]obj
	jobs   map[int][]obj
	// broken replaces the answers to requests with this in their path.
	broken map[string]func() (string, error)

	afterAsking func()
	lateBy      int // how many times our run can't be read at first
	cancelErr   error

	asked, cancelled int
}

// newWorld is one with nothing against a run.
func newWorld(t *testing.T) *world {
	pass := []obj{{"name": "one", "conclusion": "success"}, {"name": "two", "conclusion": "success"}}
	return &world{
		t:   t,
		tip: sha,
		runs: map[string][]obj{
			"ci.yml":      {aRun(10, "completed", "success")},
			"journey.yml": {aRun(20, "completed", "success")},
			workflow:      {aRun(30, "completed", "success")},
		},
		jobs:   map[int][]obj{10: pass, 11: pass, 20: pass, 21: pass},
		broken: map[string]func() (string, error){},
	}
}

func (w *world) run(_ context.Context, name string, args ...string) (string, error) {
	switch line := name + " " + strings.Join(args, " "); line {
	case "git status --porcelain --untracked-files=normal":
		return w.dirty, w.gitErr
	case "git rev-parse HEAD":
		return sha + "\n", nil
	case "env GOOS=linux go vet -tags tailscale github.com/bulkhead-labs/tailsuite/...":
		if w.duringVet != nil {
			w.duringVet()
		}
		return "", w.vetErr
	default:
		w.t.Fatalf("unexpected command: %s", line)
		return "", nil
	}
}

func (w *world) api(ctx context.Context, method, path, body string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	for part, answer := range w.broken {
		if strings.Contains(path, part) {
			return answer()
		}
	}
	u, err := url.Parse(path)
	if err != nil {
		w.t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(u.Path, "repos/bulkhead-labs/tailsuite/")
	if !ok {
		w.t.Fatalf("a request outside the repository: %s", path)
	}
	answer := func(v any) (string, error) {
		b, err := json.Marshal(v)
		return string(b), err
	}
	parts := strings.Split(rest, "/")
	switch request := method + " " + rest; {
	case request == "GET git/ref/heads/"+branch:
		if w.tip == "" {
			return "", errors.New("gh: Not Found (HTTP 404)")
		}
		return answer(obj{"ref": "refs/heads/" + branch, "object": obj{"type": "commit", "sha": w.tip}})
	case request == "GET compare/main..."+sha:
		status := "ahead"
		if w.behind > 0 {
			status = "diverged"
		}
		return answer(obj{"status": status, "ahead_by": 3, "behind_by": w.behind})
	case method == "GET" && len(parts) == 4 && parts[1] == "workflows" && parts[3] == "runs":
		return answer(w.page(parts[2], u.Query()))
	case method == "GET" && len(parts) == 4 && parts[3] == "jobs":
		id, _ := strconv.Atoi(parts[2])
		return answer(obj{"total_count": len(w.jobs[id]), "jobs": w.jobs[id]})
	case request == "POST actions/workflows/tailscale.yml/dispatches":
		if want := `{"ref":"` + branch + `","return_run_details":true}`; body != want {
			w.t.Errorf("asked with %s, want %s", body, want)
		}
		w.asked++
		if w.afterAsking != nil {
			w.afterAsking()
		}
		ours := aRun(ourRun, "waiting", "")
		ours["event"], ours["path"], ours["head_sha"] = "workflow_dispatch", ".github/workflows/tailscale.yml", w.tip
		w.runs[workflow] = append([]obj{ours}, w.runs[workflow]...)
		return answer(obj{"workflow_run_id": ourRun, "html_url": "https://github.com/x"})
	case request == fmt.Sprintf("GET actions/runs/%d", ourRun) && w.asked == 1:
		if w.lateBy > 0 {
			w.lateBy--
			return "", errors.New("gh: Not Found (HTTP 404)")
		}
		for _, r := range w.runs[workflow] {
			if r["id"] == ourRun {
				return answer(r)
			}
		}
	case request == fmt.Sprintf("POST actions/runs/%d/cancel", ourRun) && w.asked == 1:
		w.cancelled++
		return "{}", w.cancelErr
	}
	w.t.Fatalf("unexpected request: %s %s", method, path)
	return "", nil
}

// page is one page of a workflow's runs.
func (w *world) page(file string, q url.Values) obj {
	runs := slices.Clone(w.runs[file])
	if want := q.Get("head_sha"); want != "" {
		runs = slices.DeleteFunc(runs, func(r obj) bool { return r["head_sha"] != want })
	}
	size, _ := strconv.Atoi(q.Get("per_page"))
	page, _ := strconv.Atoi(q.Get("page"))
	from := min((page-1)*size, len(runs))
	return obj{"total_count": len(runs), "workflow_runs": runs[from:min(from+size, len(runs))]}
}

// start runs the program in this world, and returns its exit code and what it
// printed.
func (w *world) start(ctx context.Context, args ...string) (int, string) {
	var out strings.Builder
	code := tool{api: w.api, run: w.run, sleep: func(time.Duration) {}}.main(ctx, args, &out, &out)
	return code, out.String()
}

func says(answer string) func() (string, error) {
	return func() (string, error) { return answer, nil }
}

func fails() (string, error) { return "", errors.New("gh: Server Error (HTTP 502)") }

func TestRefusals(t *testing.T) {
	type refusal struct {
		name string
		set  func(*world)
		want string
	}
	broken := func(part string, answer func() (string, error)) func(*world) {
		return func(w *world) { w.broken[part] = answer }
	}
	nightly := aRun(31, "pending", "")
	nightly["event"], nightly["head_branch"] = "schedule", "main"

	cases := []refusal{
		{"checkout dirty", func(w *world) { w.dirty = "?? new.go\n" }, "?? new.go"},
		{"checkout unreadable", func(w *world) { w.gitErr = errors.New("not a git repository") }, "can't read the checkout: not a git repository"},

		{"branch not pushed", func(w *world) { w.tip = "" }, "push it first"},
		{"branch elsewhere", func(w *world) { w.tip = other }, "is at " + other + " on GitHub, and the checkout is at " + sha},
		{"branch unreadable/call fails", broken("git/ref", fails), "can't tell where"},
		{"branch unreadable/no commit", broken("git/ref", says(`{}`)), "can't tell where"},
		{"branch moves during vet", func(w *world) { w.duringVet = func() { w.tip = other } }, "is at " + other},

		{"behind main", func(w *world) { w.behind = 2 }, "lacks 2 commits of main: merge main"},
		{"main unreadable/call fails", broken("compare/", fails), "can't tell whether " + branch + " contains main"},
		{"main unreadable/no count", broken("compare/", says(`{"status": "ahead"}`)), "can't tell whether " + branch + " contains main"},
		{"main unreadable/no status", broken("compare/", says(`{"behind_by": 0}`)), "can't tell whether " + branch + " contains main"},
		{"main moves during vet", func(w *world) { w.duringVet = func() { w.behind = 1 } }, "lacks 1 commits of main"},

		{"vet fails", func(w *world) { w.vetErr = errors.New("x_test.go:1:1: undefined: y") }, "undefined: y"},

		{"nightly unfinished", func(w *world) { w.runs[workflow] = []obj{nightly} }, "(schedule, on main). Try again when it ends"},
		{"another run, second page", func(w *world) {
			w.runs[workflow] = append(slices.Repeat([]obj{aRun(40, "completed", "success")}, 100), aRun(31, "waiting", ""))
		}, "actions/runs/31"},
		{"another run during vet", func(w *world) {
			w.duringVet = func() { w.runs[workflow] = []obj{aRun(31, "waiting", "")} }
		}, "actions/runs/31"},
		{"runs unreadable/call fails", broken(workflow, fails), "can't tell whether another run"},
		{"runs unreadable/bad JSON", broken(workflow, says(`<html>`)), "can't tell whether another run"},
		{"runs unreadable/no list", broken(workflow, says(`{}`)), "can't tell whether another run"},
		{"runs unreadable/no status", broken(workflow, says(`{"total_count": 1, "workflow_runs": [{"id": 31}]}`)), "can't tell whether another run"},
		{"runs unreadable/fewer than it says", broken(workflow, says(`{"total_count": 1, "workflow_runs": []}`)), "can't tell whether another run"},
		{"runs unreadable/list changes", func(w *world) {
			w.runs[workflow] = slices.Repeat([]obj{aRun(40, "completed", "success")}, 101)
			w.broken["page=2"] = says(`{"total_count": 102, "workflow_runs": [{"id": 40, "status": "completed"}, {"id": 40, "status": "completed"}]}`)
		}, "can't tell whether another run"},
	}
	for _, status := range []string{"waiting", "queued", "pending", "in_progress", "made_up"} {
		cases = append(cases, refusal{"another run/" + status, func(w *world) {
			w.runs[workflow] = append(w.runs[workflow], aRun(31, status, ""))
		}, "another run of tailscale.yml is " + status + ", and only one can be at a time: https://github.com/bulkhead-labs/tailsuite/actions/runs/31 (pull_request, on some-branch)"})
	}
	for file, id := range map[string]int{"ci.yml": 10, "journey.yml": 20} {
		runs := func(rs ...obj) func(*world) { return func(w *world) { w.runs[file] = rs } }
		jobs := func(js ...obj) func(*world) { return func(w *world) { w.jobs[id] = js } }
		start := "gh workflow run " + file
		if file == "journey.yml" {
			start = "mark the pull request ready, or start it with `" + start
		}
		link := fmt.Sprintf("actions/runs/%d", id)
		elsewhere := fmt.Sprintf(`{"total_count": 1, "workflow_runs": [{"id": 5, "status": "completed", "conclusion": "success", "head_sha": "%s"}]}`, other)
		for _, c := range []refusal{
			{"not there yet", runs(), "hasn't run on " + sha},
			{"not there yet, how to start it", runs(), start},
			{"still running", runs(aRun(id, "in_progress", "")), "still running on " + sha + ": https://github.com/bulkhead-labs/tailsuite/" + link},
			{"failed/failure", runs(aRun(id, "completed", "failure")), "failed on " + sha + ` ("failure")`},
			{"failed/timed_out", runs(aRun(id, "completed", "timed_out")), `("timed_out")`},
			{"failed/unknown", runs(aRun(id, "completed", "made_up")), `("made_up")`},
			{"failed/no conclusion", runs(aRun(id, "completed", "")), `("")`},
			{"skipped", runs(aRun(id, "completed", "skipped")), "was skipped on " + sha + ", which proves nothing"},
			{"skipped, how to start it", runs(aRun(id, "completed", "skipped")), start},
			{"cancelled", runs(aRun(id, "completed", "cancelled")), "was cancelled on " + sha},
			{"a job skipped", jobs(obj{"name": "one", "conclusion": "success"}, obj{"name": "two", "conclusion": "skipped"}), `without its job "two" ("skipped")`},
			{"no jobs", jobs(), "passed with no job"},
			{"unreadable/call fails", broken(file, fails), "can't tell whether " + file + " passed"},
			{"unreadable/bad JSON", broken(file, says(`<html>`)), "can't tell whether " + file + " passed"},
			{"unreadable/another commit", broken(file, says(elsewhere)), "can't tell whether " + file + " passed"},
			{"unreadable/fewer runs", broken(file, says(`{"total_count": 1, "workflow_runs": []}`)), "can't tell whether " + file + " passed"},
			{"unreadable/jobs fail", broken(link+"/jobs", fails), "can't tell whether every job of " + file + " passed"},
			{"unreadable/fewer jobs", broken(link+"/jobs", says(`{"total_count": 2, "jobs": [{"name": "one", "conclusion": "success"}]}`)), "can't tell whether every job of " + file + " passed"},
			{"one still running", runs(aRun(id, "completed", "success"), aRun(id+1, "queued", "")), "still running"},
			{"one failed", runs(aRun(id+1, "completed", "success"), aRun(id, "completed", "failure")), "or re-run it: https://github.com/bulkhead-labs/tailsuite/" + link},
			{"one with a job skipped", func(w *world) {
				w.runs[file] = []obj{aRun(id, "completed", "success"), aRun(id+1, "completed", "success")}
				w.jobs[id+1] = []obj{{"name": "one", "conclusion": "skipped"}}
			}, "without its job"},
		} {
			c.name = file + "/" + c.name
			cases = append(cases, c)
		}
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.set(w)
			code, out := w.start(t.Context(), branch)
			if code != 1 || !strings.HasPrefix(out, "Nothing was asked for: ") || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want 1 and %q:\n%s", code, c.want, out)
			}
			if w.asked != 0 {
				t.Error("it asked for a run")
			}
		})
	}
}

func TestAsks(t *testing.T) {
	for name, set := range map[string]func(*world){
		"nothing against it": func(*world) {},
		"skipped twin": func(w *world) {
			w.runs["journey.yml"] = []obj{aRun(20, "completed", "success"), aRun(21, "completed", "skipped")}
		},
		"cancelled twin": func(w *world) {
			w.runs["ci.yml"] = []obj{aRun(11, "completed", "cancelled"), aRun(10, "completed", "success")}
		},
		"earlier runs over": func(w *world) {
			w.runs[workflow] = nil
			for i, c := range []string{"success", "failure", "cancelled", "skipped"} {
				w.runs[workflow] = append(w.runs[workflow], aRun(30+i, "completed", c))
			}
		},
		"no earlier run":  func(w *world) { w.runs[workflow] = nil },
		"run shows late":  func(w *world) { w.lateBy = 3 },
		"a newer request": func(w *world) { w.afterAsking = func() { w.runs[workflow] = []obj{aRun(ourRun+1, "pending", "")} } },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			set(w)
			code, out := w.start(t.Context(), branch)
			if code != 0 || !strings.Contains(out, "Asked for https://github.com/bulkhead-labs/tailsuite/actions/runs/900\n") || !strings.Contains(out, sha) {
				t.Errorf("exit %d:\n%s", code, out)
			}
			for _, want := range []string{"https://github.com/bulkhead-labs/tailsuite/compare/main..." + sha + "\n", `docs/process.md, "Approving a branch-run"`} {
				if !strings.Contains(out, want) {
					t.Errorf("the message lacks %q:\n%s", want, out)
				}
			}
			if w.asked != 1 || w.cancelled != 0 {
				t.Errorf("asked %d times and cancelled %d", w.asked, w.cancelled)
			}
		})
	}
}

// TestRuleExists checks that the section the message names is there.
func TestRuleExists(t *testing.T) {
	process, err := os.ReadFile(filepath.Join("..", "..", "docs", "process.md"))
	if err != nil {
		t.Fatal(err)
	}
	if heading := "### Approving a `branch-run`"; !slices.Contains(strings.Split(string(process), "\n"), heading) {
		t.Errorf("docs/process.md has no heading %q, which the program's message names", heading)
	}
}

func TestAfterAsking(t *testing.T) {
	const cancelled = "cancelled the run just asked for, https://github.com/bulkhead-labs/tailsuite/actions/runs/900: "
	for name, c := range map[string]struct {
		set       func(*world)
		want      string
		cancelled int
	}{
		"no answer": {func(w *world) { w.broken["dispatches"] = fails }, "may still exist. Look before asking again: https://github.com/bulkhead-labs/tailsuite/actions/workflows/tailscale.yml", 0},
		"no ID":     {func(w *world) { w.broken["dispatches"] = says(`{}`) }, "no run ID in the answer", 0},
		"empty":     {func(w *world) { w.broken["dispatches"] = says("") }, "may still exist", 0},

		"never readable": {func(w *world) { w.lateBy = 1000 }, cancelled + "couldn't confirm its commit", 1},
		"another commit": {func(w *world) { w.afterAsking = func() { w.tip = other } }, cancelled + `it is a "workflow_dispatch" run of ".github/workflows/tailscale.yml" on "` + other, 1},
		"another event": {func(w *world) {
			w.broken["actions/runs/900"] = func() (string, error) {
				delete(w.broken, "actions/runs/900")
				return `{"id": 900, "head_sha": "` + sha + `", "event": "schedule", "path": ".github/workflows/tailscale.yml"}`, nil
			}
		}, cancelled + `it is a "schedule" run`, 1},
		"another workflow": {func(w *world) {
			w.broken["actions/runs/900"] = func() (string, error) {
				delete(w.broken, "actions/runs/900")
				return `{"id": 900, "head_sha": "` + sha + `", "event": "workflow_dispatch", "path": ".github/workflows/ci.yml"}`, nil
			}
		}, cancelled + `it is a "workflow_dispatch" run of ".github/workflows/ci.yml"`, 1},
		"branch moved after the run began": {func(w *world) {
			w.afterAsking = func() {
				w.broken["git/ref"] = says(`{"object": {"sha": "` + other + `"}}`)
			}
		}, cancelled + branch + " is at " + other, 1},
		"main moved": {func(w *world) { w.afterAsking = func() { w.behind = 1 } }, cancelled + branch + " lacks 1 commits of main", 1},
		"two at once": {func(w *world) {
			w.afterAsking = func() { w.runs[workflow] = []obj{aRun(ourRun-1, "waiting", "")} }
		}, "actions/runs/899", 1},
		"runs unreadable": {func(w *world) {
			w.afterAsking = func() { w.broken[workflow+"/runs"] = fails }
		}, cancelled + "can't tell whether another run", 1},
		"cancel fails": {func(w *world) {
			w.lateBy = 1000
			w.cancelErr = errors.New("HTTP 409")
		}, "don't approve https://github.com/bulkhead-labs/tailsuite/actions/runs/900, which is still there", 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.set(w)
			code, out := w.start(t.Context(), branch)
			if code != 1 || !strings.Contains(out, c.want) || strings.Contains(out, "Nothing was asked for") {
				t.Errorf("exit %d, want 1 and %q:\n%s", code, c.want, out)
			}
			if w.asked > 1 || w.cancelled != c.cancelled {
				t.Errorf("asked %d times and cancelled %d, want %d", w.asked, w.cancelled, c.cancelled)
			}
		})
	}

	t.Run("interrupted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		w := newWorld(t)
		w.afterAsking = cancel
		if code, out := w.start(ctx, branch); code != 1 || w.cancelled != 1 {
			t.Errorf("exit %d, cancelled %d times, want the run cancelled:\n%s", code, w.cancelled, out)
		}
	})
}

func TestCheckAsksForNothing(t *testing.T) {
	w := newWorld(t)
	if code, out := w.start(t.Context(), "-check", branch); code != 0 || w.asked != 0 || !strings.Contains(out, "Nothing is against") {
		t.Errorf("exit %d, asked %d times:\n%s", code, w.asked, out)
	}
	w.behind = 1
	if code, out := w.start(t.Context(), "-check", branch); code != 1 || w.asked != 0 {
		t.Errorf("behind main: exit %d, asked %d times:\n%s", code, w.asked, out)
	}
}

// Go's flags end at the first argument that isn't one, so "branch -check"
// mustn't be read as a request.
func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {""}, {"a", "b"}, {branch, "-check"}, {"-approve", branch}} {
		w := newWorld(t)
		if code, out := w.start(t.Context(), args...); code != 1 || w.asked != 0 {
			t.Errorf("%q: exit %d, asked %d times:\n%s", args, code, w.asked, out)
		}
	}
}

// TestGH runs the real request against a gh of its own.
func TestGH(t *testing.T) {
	dir := t.TempDir()
	stub := `#!/bin/sh
echo "$*" >"$STUB/args"
cat >"$STUB/body"
if [ -e "$STUB/fail" ]; then
  echo '{"message": "Not Found"}'
  echo 'gh: Not Found (HTTP 404)' >&2
  exit 1
fi
echo '{"ok": true}'
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(stub), 0o700); err != nil { //nolint:gosec // G306: a stub that has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB", dir)
	check := func(file, want string) {
		t.Helper()
		if got, err := os.ReadFile(filepath.Join(dir, file)); err != nil || strings.TrimSpace(string(got)) != want {
			t.Errorf("%s: %q (err %v), want %q", file, got, err, want)
		}
	}

	const common = "api --hostname github.com -H X-GitHub-Api-Version: 2022-11-28 -X "
	if got, err := gh(t.Context(), "POST", "repos/x", `{"ref": "b"}`); err != nil || strings.TrimSpace(got) != `{"ok": true}` {
		t.Errorf("POST: %q, %v", got, err)
	}
	check("args", common+"POST repos/x --input -")
	check("body", `{"ref": "b"}`)

	if _, err := gh(t.Context(), "GET", "repos/y", ""); err != nil {
		t.Error(err)
	}
	check("args", common+"GET repos/y")
	check("body", "")

	if err := os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := gh(t.Context(), "GET", "repos/y", ""); err == nil || got != "" || !strings.Contains(err.Error(), "(HTTP 404)") {
		t.Errorf("a failure: %q, %v", got, err)
	}
}
