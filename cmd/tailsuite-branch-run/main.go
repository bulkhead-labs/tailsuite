// Command tailsuite-branch-run asks GitHub for a branch-run: tailscale.yml on
// a branch, with real Tailscale, which needs an approval (decisions 0058
// and 0073). It refuses, with the reason, a run that isn't worth one. It never
// approves one.
//
//	go run ./cmd/tailsuite-branch-run [-check] <branch>
//
// Run it in a clean checkout of the branch's pushed commit. With -check it
// only says whether anything is against a run. It needs gh, logged in.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	repo     = "bulkhead-labs/tailsuite"
	workflow = "tailscale.yml"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := tool{api: gh, run: command, sleep: time.Sleep}.main(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// tool is the program with its ways out, which tests replace.
type tool struct {
	// api makes one request to GitHub's API and returns the answer's body.
	api func(ctx context.Context, method, path, body string) (string, error)
	// run runs a command here and returns what it printed.
	run   func(ctx context.Context, name string, args ...string) (string, error)
	sleep func(time.Duration)
}

func (t tool) main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tailsuite-branch-run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	checkOnly := flags.Bool("check", false, "check only, and ask for nothing")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if flags.NArg() != 1 || flags.Arg(0) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: tailsuite-branch-run [-check] <branch>")
		return 1
	}
	branch := flags.Arg(0)

	sha, err := t.ready(ctx, branch)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Nothing was asked for: %v\n", err)
		return 1
	}
	if *checkOnly {
		_, _ = fmt.Fprintf(stdout, "Nothing is against a branch-run of %s on %s. Nothing was asked for.\n", branch, sha)
		return 0
	}
	id, err := t.ask(ctx, branch, sha)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, `Asked for %s
It is on %s, which contains main and passed ci, journey and go vet.
It waits for an approval. Whoever gives it must read that commit's diff, workflows first:
https://github.com/%s/compare/main...%s
When an agent may: docs/process.md, "Approving a branch-run".
`, runLink(id), sha, repo, sha)
	return 0
}

// ready returns the commit checked out here if a run on it is worth an
// approval, and otherwise what's against it.
func (t tool) ready(ctx context.Context, branch string) (string, error) {
	dirty, err := t.run(ctx, "git", "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return "", fmt.Errorf("can't read the checkout: %w", err)
	}
	if dirty != "" {
		return "", fmt.Errorf("the checkout has files that aren't committed. Commit or remove them first:\n%s", dirty)
	}
	sha, err := t.run(ctx, "git", "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("can't read the checkout: %w", err)
	}
	sha = strings.TrimSpace(sha)

	if err := t.check(ctx, branch, sha); err != nil {
		return "", err
	}
	// ./... would leave out what's above the current folder.
	if _, err := t.run(ctx, "env", "GOOS=linux", "go", "vet", "-tags", "tailscale", "github.com/"+repo+"/..."); err != nil {
		return "", fmt.Errorf("go vet -tags tailscale fails: %w", err)
	}
	// Vet can take minutes, and any of this may have changed meanwhile.
	return sha, t.check(ctx, branch, sha)
}

// check says what GitHub has against a run on sha.
func (t tool) check(ctx context.Context, branch, sha string) error {
	if err := t.current(ctx, branch, sha); err != nil {
		return err
	}
	for _, file := range []string{"ci.yml", "journey.yml"} {
		if err := t.passed(ctx, file, branch, sha); err != nil {
			return err
		}
	}
	return t.alone(ctx, math.MaxInt64)
}

// current says whether the branch is at sha on GitHub, and sha contains main.
func (t tool) current(ctx context.Context, branch, sha string) error {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := t.get(ctx, "git/ref/heads/"+(&url.URL{Path: branch}).EscapedPath(), &ref)
	switch {
	case err != nil && strings.Contains(err.Error(), "(HTTP 404)"):
		return fmt.Errorf("%s isn't on GitHub: push it first", branch)
	case err != nil:
		return fmt.Errorf("can't tell where %s is on GitHub: %w", branch, err)
	case ref.Object.SHA == "":
		return fmt.Errorf("can't tell where %s is on GitHub: no commit in the answer", branch)
	case ref.Object.SHA != sha:
		return fmt.Errorf("%s is at %s on GitHub, and the checkout is at %s", branch, ref.Object.SHA, sha)
	}

	var main struct {
		Status   string `json:"status"`
		BehindBy *int   `json:"behind_by"`
	}
	if err := t.get(ctx, "compare/main..."+sha+"?per_page=1", &main); err != nil {
		return fmt.Errorf("can't tell whether %s contains main: %w", branch, err)
	}
	switch {
	case main.BehindBy != nil && *main.BehindBy > 0:
		return fmt.Errorf("%s lacks %d commits of main: merge main, then wait for ci and journey", branch, *main.BehindBy)
	case main.BehindBy == nil || main.Status != "ahead" && main.Status != "identical":
		return fmt.Errorf("can't tell whether %s contains main: the answer is incomplete", branch)
	}
	return nil
}

// passed says whether a workflow passed on sha, with every one of its jobs.
func (t tool) passed(ctx context.Context, file, branch, sha string) error {
	runs, err := t.runs(ctx, file, "&head_sha="+sha)
	if err != nil {
		return fmt.Errorf("can't tell whether %s passed: %w", file, err)
	}
	start := fmt.Sprintf("start it with `gh workflow run %s -R %s --ref %s`", file, repo, branch)
	if file == "journey.yml" {
		start = "mark the pull request ready, or " + start
	}
	why := fmt.Errorf("%s hasn't run on %s: %s", file, sha, start)
	passed := false
	for _, r := range runs {
		switch {
		case r.HeadSHA != sha:
			return fmt.Errorf("can't tell whether %s passed: GitHub answered with a run on another commit, %s", file, runLink(r.ID))
		case r.Status != "completed":
			return fmt.Errorf("%s is still running on %s: %s", file, sha, runLink(r.ID))
		case r.Conclusion == "skipped", r.Conclusion == "cancelled":
			// It proves nothing. A push to a draft leaves a skipped journey.
			why = fmt.Errorf("%s was %s on %s, which proves nothing: %s\n%s", file, r.Conclusion, sha, runLink(r.ID), start)
		case r.Conclusion != "success":
			return fmt.Errorf("%s failed on %s (%q): fix it, or re-run it: %s", file, sha, r.Conclusion, runLink(r.ID))
		default:
			if err := t.allJobs(ctx, file, r.ID); err != nil {
				return err
			}
			passed = true
		}
	}
	if !passed {
		return why
	}
	return nil
}

// allJobs says whether every job of a successful run ran and passed: GitHub
// calls a run with skipped jobs a success too.
func (t tool) allJobs(ctx context.Context, file string, id int64) error {
	var got struct {
		Total *int `json:"total_count"`
		Jobs  []struct {
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
		} `json:"jobs"`
	}
	err := t.get(ctx, fmt.Sprintf("actions/runs/%d/jobs?per_page=100", id), &got)
	if err == nil && (got.Total == nil || *got.Total != len(got.Jobs)) {
		err = errors.New("the list of jobs is incomplete")
	}
	if err != nil {
		return fmt.Errorf("can't tell whether every job of %s passed: %w: %s", file, err, runLink(id))
	}
	if len(got.Jobs) == 0 {
		return fmt.Errorf("%s passed with no job: %s", file, runLink(id))
	}
	for _, j := range got.Jobs {
		if j.Conclusion != "success" {
			return fmt.Errorf("%s passed without its job %q (%q): %s", file, j.Name, j.Conclusion, runLink(id))
		}
	}
	return nil
}

// alone says whether another run of the workflow, older than before, is
// unfinished. They share one concurrency group with the nightly, which keeps
// one pending run and cancels the one before it.
func (t tool) alone(ctx context.Context, before int64) error {
	runs, err := t.runs(ctx, workflow, "")
	if err != nil {
		return fmt.Errorf("can't tell whether another run of %s is waiting: %w", workflow, err)
	}
	for _, r := range runs {
		// Not the API's status filter: it answers a status it doesn't know
		// with no runs and no error.
		if r.Status != "completed" && r.ID < before {
			return fmt.Errorf("another run of %s is %s, and only one can be at a time: %s (%s, on %s). Try again when it ends", workflow, r.Status, runLink(r.ID), r.Event, r.HeadBranch)
		}
	}
	return nil
}

// ask asks for the run and returns its ID once it's sure of its commit.
// GitHub takes a branch and not a commit, so the branch may have moved since
// it was checked. A run it can't be sure of is cancelled.
func (t tool) ask(ctx context.Context, branch, sha string) (int64, error) {
	body, err := json.Marshal(map[string]any{"ref": branch, "return_run_details": true})
	if err != nil {
		return 0, err
	}
	var asked struct {
		ID int64 `json:"workflow_run_id"`
	}
	answer, err := t.api(ctx, "POST", "repos/"+repo+"/actions/workflows/"+workflow+"/dispatches", string(body))
	if err == nil {
		err = json.Unmarshal([]byte(answer), &asked)
	}
	if err == nil && asked.ID == 0 {
		err = errors.New("no run ID in the answer")
	}
	if err != nil {
		return 0, fmt.Errorf("GitHub didn't confirm the run, and it may still exist. Look before asking again: https://github.com/%s/actions/workflows/%s\n%w", repo, workflow, err)
	}

	err = t.confirm(ctx, branch, sha, asked.ID)
	if err == nil {
		return asked.ID, nil
	}
	// Even after an interrupt.
	if _, cancelErr := t.api(context.WithoutCancel(ctx), "POST", fmt.Sprintf("repos/%s/actions/runs/%d/cancel", repo, asked.ID), ""); cancelErr != nil {
		return 0, fmt.Errorf("don't approve %s, which is still there: %w\nCancelling it failed: %w", runLink(asked.ID), err, cancelErr)
	}
	return 0, fmt.Errorf("cancelled the run just asked for, %s: %w", runLink(asked.ID), err)
}

// confirm says whether the run is the one that was checked, and still worth
// an approval.
func (t tool) confirm(ctx context.Context, branch, sha string, id int64) error {
	var r run
	var err error
	for try := range 10 {
		if try > 0 {
			t.sleep(3 * time.Second) // a new run can take a moment to show
		}
		r = run{}
		if err = t.get(ctx, fmt.Sprintf("actions/runs/%d", id), &r); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("couldn't confirm its commit: %w", err)
	}
	if r.HeadSHA != sha || r.Event != "workflow_dispatch" || r.Path != ".github/workflows/"+workflow {
		return fmt.Errorf("it is a %q run of %q on %q, and the commit checked is %s: did the branch move?", r.Event, r.Path, r.HeadSHA, sha)
	}
	if err := t.current(ctx, branch, sha); err != nil {
		return err
	}
	// If two sessions ask at once, the later run gives way.
	return t.alone(ctx, id)
}

// run is a workflow run, as GitHub's API gives it.
type run struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Event      string `json:"event"`
	Path       string `json:"path"`
	HeadSHA    string `json:"head_sha"`
	HeadBranch string `json:"head_branch"`
}

func runLink(id int64) string {
	return fmt.Sprintf("https://github.com/%s/actions/runs/%d", repo, id)
}

// runs lists every run of a workflow, or fails: a run left out could be the
// one that matters.
func (t tool) runs(ctx context.Context, file, query string) ([]run, error) {
	var all []run
	total := -1
	for page := 1; ; page++ {
		var got struct {
			Total *int  `json:"total_count"`
			Runs  []run `json:"workflow_runs"`
		}
		if err := t.get(ctx, fmt.Sprintf("actions/workflows/%s/runs?per_page=100&page=%d%s", file, page, query), &got); err != nil {
			return nil, err
		}
		if got.Total == nil || total >= 0 && *got.Total != total {
			return nil, errors.New("GitHub's list of runs is incomplete, or changed while it was read")
		}
		total = *got.Total
		for _, r := range got.Runs {
			if r.ID == 0 || r.Status == "" {
				return nil, errors.New("a run in GitHub's list has no ID or status")
			}
		}
		all = append(all, got.Runs...)
		if len(all) >= total {
			return all, nil
		}
		if len(got.Runs) == 0 {
			return nil, fmt.Errorf("GitHub listed %d runs of %d", len(all), total)
		}
	}
}

// get reads one answer about the repository.
func (t tool) get(ctx context.Context, path string, into any) error {
	answer, err := t.api(ctx, "GET", "repos/"+repo+"/"+path, "")
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(answer), into)
}

// gh makes the request with gh, which holds the login.
func gh(ctx context.Context, method, path, body string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"api", "--hostname", "github.com", "-H", "X-GitHub-Api-Version: 2022-11-28", "-X", method, path}
	if body != "" {
		args = append(args, "--input", "-")
	}
	return output(ctx, body, "gh", args...)
}

func command(ctx context.Context, name string, args ...string) (string, error) {
	return output(ctx, "", name, args...)
}

// output runs a command and returns its stdout, or an error with its stderr.
func output(ctx context.Context, stdin, name string, args ...string) (string, error) {
	var stdout, stderr strings.Builder
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: gh, git and go, with this program's own arguments
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w\n%s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
