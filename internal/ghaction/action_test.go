package ghaction

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/bulkhead-labs/tailsuite/internal/release"
)

// These tests run the Action's own scripts with a stand-in for tailsuite.
// They show what the scripts do with its answers. The tests tagged journey
// have the real one, on real labs.

// fake is a stand-in tailsuite that prints, writes and exits as told.
type fake struct {
	t   *testing.T
	dir string
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, dir: realTemp(t)}
	write(t, filepath.Join(f.dir, "tailsuite"), `#!/bin/sh
fake='`+f.dir+`'
printf '%s\n' "$*" >> "$fake/calls"
env | grep -E '^GITHUB_(ENV|PATH|OUTPUT|STATE|STEP_SUMMARY)=' >> "$fake/leaks"
command=$1 page='' dir=''
while [ "$#" -gt 0 ]; do
  case "$1" in --markdown) page=$2 ;; --dir) dir=$2 ;; esac
  shift
done
cat "$fake/$command.out"
cat "$fake/$command.out" >&2
if [ -f "$fake/$command.page" ]; then cp "$fake/$command.page" "$page"; fi
if [ "$command" = test ]; then mkdir "$dir/.tailsuite"; fi
exit "$(cat "$fake/$command.code")"
`)
	f.answer("test", 0, "tests ran\n", "TEST PAGE\n")
	f.answer("diff", 0, "diff ran\n", "DIFF PAGE\n")
	return f
}

func (f *fake) answer(command string, code int, out, page string) {
	f.t.Helper()
	write(f.t, filepath.Join(f.dir, command+".code"), fmt.Sprint(code))
	write(f.t, filepath.Join(f.dir, command+".out"), out)
	if page == "" {
		_ = os.Remove(filepath.Join(f.dir, command+".page"))
		return
	}
	write(f.t, filepath.Join(f.dir, command+".page"), page)
}

func (f *fake) install() string { return installs(filepath.Join(f.dir, "tailsuite")) }

// calls are the command lines it was run with.
func (f *fake) calls() []string {
	b, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// synthetic writes the two files that make a folder a project. The stand-in
// reads neither.
func synthetic(folder string) func(dir string) {
	return func(dir string) {
		for _, name := range []string{"lab.yaml", "policy.hujson"} {
			p := filepath.Join(dir, folder, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				panic(err)
			}
			if err := os.WriteFile(p, []byte("synthetic\n"), 0o600); err != nil {
				panic(err)
			}
		}
	}
}

func nothing(string) {}

func normalPR(t *testing.T) pullRequest { return openPR(t, "2", synthetic("net"), nothing) }

func TestActionRunsTestThenDiff(t *testing.T) {
	pr, f := normalPR(t), newFake(t)
	r := newJob(t, pr, f.install()).run()
	if !r.passed() || r.summary != "TEST PAGE\nDIFF PAGE\n" {
		t.Errorf("%v, page %q\n%v", r.outcome, r.summary, r.log)
	}
	calls := f.calls()
	net := filepath.Join(pr.workspace, "net")
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "test --dir "+net+" --engine headscale --markdown ") ||
		!strings.HasPrefix(calls[1], "diff --dir "+net+" --base "+pr.base+" --engine headscale --markdown ") {
		t.Errorf("tailsuite was run as\n%s", strings.Join(calls, "\n"))
	}
	if leaks := read(t, filepath.Join(f.dir, "leaks")); leaks != "" {
		t.Errorf("tailsuite was given the runner's files:\n%s", leaks)
	}
	if !strings.Contains(r.log["install"], "stand-in for "+strings.TrimSpace(read(t, repoFile(t, "action", "version")))) {
		t.Errorf("the version wasn't stamped: %s", r.log["install"])
	}
}

// Test's exit is the job's, and the diff is on the page all the same.
func TestActionFailsOnAFailedTest(t *testing.T) {
	pr := normalPR(t)
	for code, says := range map[int]string{1: "The run failed.", 2: "The run proved too little to pass.", 3: "tailsuite couldn't run the tests", 137: "tailsuite couldn't run the tests"} {
		f := newFake(t)
		f.answer("test", code, "tests ran\n", "TEST PAGE\n")
		r := newJob(t, clean(t, pr), f.install()).run()
		if r.passed() || r.outcome["test"] != "failure" || r.outcome["diff"] != "success" {
			t.Errorf("exit %d: %v", code, r.outcome)
		}
		if !strings.Contains(r.summary, "DIFF PAGE") || strings.Contains(r.summary, "TEST PAGE") != (code < 3) {
			t.Errorf("exit %d: the page is %q", code, r.summary)
		}
		if !strings.Contains(strings.Join(r.commands, "\n"), "::error title=tailsuite::"+says) {
			t.Errorf("exit %d: no error that says %q in %q", code, says, r.commands)
		}
	}
	// It passed, and left nothing to show for it.
	f := newFake(t)
	f.answer("test", 0, "tests ran\n", "")
	if r := newJob(t, clean(t, pr), f.install()).run(); r.passed() || !strings.Contains(r.summary, "nothing is proven") {
		t.Errorf("no page: %v, %q", r.outcome, r.summary)
	}
}

// clean takes away what the last job left in the workspace.
func clean(t *testing.T, pr pullRequest) pullRequest {
	t.Helper()
	git(t, pr.workspace, "clean", "-ffdxq")
	return pr
}

// "Couldn't compare" must never look like "nothing opened" (0001).
func TestActionFailsWhenDiffCouldNotRun(t *testing.T) {
	pr := normalPR(t)
	for name, c := range map[string]struct {
		code int
		page string
	}{"it couldn't run": {3, ""}, "it couldn't, after a page": {3, "DIFF PAGE\n"}, "it was killed": {137, ""}, "it left no page": {0, ""}} {
		f := newFake(t)
		f.answer("diff", c.code, "the reason: </pre>\n", c.page)
		r := newJob(t, clean(t, pr), f.install()).run()
		if r.passed() || r.outcome["diff"] != "failure" {
			t.Errorf("%s: %v", name, r.outcome)
		}
		if strings.Contains(r.summary, "DIFF PAGE") || strings.Contains(r.summary, "the reason: ") || !strings.Contains(r.summary, "nothing says which paths it opens") {
			t.Errorf("%s: the page is %q", name, r.summary)
		}
		if !strings.Contains(r.log["diff"], "the reason: ") {
			t.Errorf("%s: the log lacks the reason: %q", name, r.log["diff"])
		}
	}
}

func TestActionWhenTheBaseHasNoProject(t *testing.T) {
	for name, c := range map[string]struct {
		base, head func(string)
		compares   bool
	}{
		"no folder":                    {nothing, synthetic("net"), false},
		"another folder":               {synthetic("old"), synthetic("net"), false},
		"a folder without":             {func(dir string) { write(t, filepath.Join(dir, "net", "README"), "x") }, synthetic("net"), false},
		"both files":                   {synthetic("net"), nothing, true},
		"one of the two":               {inOrder(synthetic("net"), remove(t, "net/lab.yaml")), synthetic("net"), true},
		"a link to a project":          {inOrder(synthetic("old"), link(t, "old", "net")), inOrder(remove(t, "net"), synthetic("net")), true},
		"a link to a folder without":   {inOrder(synthetic("old"), link(t, ".", "net")), inOrder(remove(t, "net"), synthetic("net")), true},
		"a link out of the repository": {link(t, "../..", "net"), inOrder(remove(t, "net"), synthetic("net")), true},
		"a submodule":                  {gitlink(t, "net"), inOrder(remove(t, "net"), synthetic("net")), true},
		"a file in its place":          {func(dir string) { write(t, filepath.Join(dir, "net"), "x") }, inOrder(remove(t, "net"), synthetic("net")), true},
	} {
		pr, f := openPR(t, "2", c.base, c.head), newFake(t)
		// A green check is only about this commit, so the page names it.
		note := "\nThe base, commit " + pr.base[:12] + ", has no tailsuite project in this folder, so there's nothing to compare with."
		r := newJob(t, pr, f.install()).run()
		if !r.passed() || !strings.HasPrefix(r.summary, "TEST PAGE\n") {
			t.Errorf("%s: %v, page %q\n%v", name, r.outcome, r.summary, r.log)
		}
		if ran := len(f.calls()) == 2; ran != c.compares || strings.Contains(r.summary, note) == c.compares || strings.Contains(r.summary, "nothing to compare with") == c.compares {
			t.Errorf("%s: compared %v, want %v; the page is %q", name, ran, c.compares, r.summary)
		}
	}
}

// What the base has a level up counts too, when the project is deeper.
func TestActionWhenTheBasesParentFolderIsNotOne(t *testing.T) {
	for name, base := range map[string]func(string){
		"a link":      inOrder(synthetic("real/net"), link(t, "real", "nets")),
		"a submodule": gitlink(t, "nets"),
	} {
		f := newFake(t)
		j := newJob(t, openPR(t, "2", base, inOrder(remove(t, "nets"), synthetic("nets/net"))), f.install())
		j.project = "nets/net"
		if r := j.run(); !r.passed() || len(f.calls()) != 2 || strings.Contains(r.summary, "nothing to compare with") {
			t.Errorf("%s: %v, tailsuite was run as %q, and the page is %q", name, r.outcome, f.calls(), r.summary)
		}
	}
	// A partial clone (checkout's filter) has the link's name and not where
	// it leads. That isn't a base without a project.
	pr, f := openPR(t, "2", inOrder(synthetic("old"), link(t, "old", "net")), inOrder(remove(t, "net"), synthetic("net"))), newFake(t)
	id := git(t, pr.workspace, "rev-parse", pr.base+":net")
	if err := os.Remove(filepath.Join(pr.workspace, ".git", "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
	if r := newJob(t, pr, f.install()).run(); len(f.calls()) != 2 || strings.Contains(r.summary, "nothing to compare with") {
		t.Errorf("a partial clone: %v, tailsuite was run as %q, and the page is %q", r.outcome, f.calls(), r.summary)
	}
}

// link, remove and gitlink change one name in a repository, and inOrder
// makes one change of several.
func link(t *testing.T, target, name string) func(string) {
	return func(dir string) {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func remove(t *testing.T, name string) func(string) {
	return func(dir string) {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func move(t *testing.T, from, to string) func(string) {
	return func(dir string) {
		if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
}

// gitlink makes the folder a submodule, with a project in it.
func gitlink(t *testing.T, name string) func(string) {
	return func(dir string) {
		sub := filepath.Join(dir, name)
		synthetic(".")(sub)
		git(t, sub, "init", "-q", "-b", "main")
		commitAll(t, sub)
	}
}

func inOrder(fs ...func(string)) func(string) {
	return func(dir string) {
		for _, f := range fs {
			f(dir)
		}
	}
}

// The project input names one folder, in the pull request and in its base.
// If the pull request could make that name lead elsewhere, its author would
// choose what it's compared with.
func TestActionRefusesAProjectThatLeadsElsewhere(t *testing.T) {
	const isLink, noFolder, elsewhere = "is a symlink", "isn't a folder of the commit checked out", "is in another repository"
	two := inOrder(synthetic("net"), synthetic("staging"))
	for name, c := range map[string]struct {
		base, head    func(string)
		project, says string
	}{
		"moved, with a link left behind":       {synthetic("net"), inOrder(move(t, "net", "other"), link(t, "other", "net")), "net", isLink},
		"its parent moved, with a link":        {synthetic("nets/net"), inOrder(move(t, "nets", "real"), link(t, "real", "nets")), "nets/net", isLink},
		"a link to another of the base's":      {two, inOrder(remove(t, "net"), link(t, "staging", "net")), "net", isLink},
		"a link through the workspace's path":  {two, inOrder(remove(t, "net"), link(t, "../work space/staging", "net")), "net", isLink},
		"a link to the top":                    {inOrder(synthetic("."), synthetic("net")), inOrder(remove(t, "net"), link(t, ".", "net")), "net", isLink},
		"a link that a longer spelling hides":  {two, inOrder(remove(t, "net"), link(t, "staging", "net")), "./net//./", isLink},
		"a link the base has too":              {inOrder(synthetic("real"), link(t, "real", "net")), nothing, "net", isLink},
		"a link the pull request leads astray": {inOrder(two, link(t, "net", "now")), inOrder(remove(t, "now"), link(t, "staging", "now")), "now", isLink},
		"a submodule":                          {synthetic("net"), inOrder(remove(t, "net"), gitlink(t, "net")), "net", noFolder},
	} {
		f := newFake(t)
		j := newJob(t, openPR(t, "2", c.base, c.head), f.install())
		j.project = c.project
		stopped(t, name, j.run(), f, c.says)
	}

	// The checkout can bring submodules along, and a step before this one can
	// make a folder.
	t.Run("a submodule that's checked out", func(t *testing.T) {
		pr, f := openPR(t, "2", synthetic("net"), inOrder(remove(t, "net"), gitlink(t, "net"))), newFake(t)
		gitlink(t, "net")(pr.workspace)
		stopped(t, "submodule", newJob(t, pr, f.install()).run(), f, elsewhere)
	})
	t.Run("a folder that isn't in the commit", func(t *testing.T) {
		pr, f := openPR(t, "2", synthetic("net"), move(t, "net", "other")), newFake(t)
		synthetic("net")(pr.workspace)
		stopped(t, "untracked", newJob(t, pr, f.install()).run(), f, noFolder)
	})
	t.Run("a checkout below the workspace", func(t *testing.T) {
		pr, f := normalPR(t), newFake(t)
		j := newJob(t, pr, f.install())
		j.workspace = filepath.Dir(pr.workspace)
		j.project = filepath.Base(pr.workspace) + "/net"
		stopped(t, "below", j.run(), f, elsewhere)
	})
}

// Every spelling of a folder is that folder, in the pull request and in the
// base, and its name is never a pattern.
func TestActionReadsTheFolderTheProjectNames(t *testing.T) {
	odd := `:(top)n*t \x [a]`
	pr := openPR(t, "2", inOrder(synthetic("nets/net"), synthetic(odd), synthetic(".")), synthetic("new"))
	for project, c := range map[string]struct {
		folder   string
		compares bool
	}{
		"nets/net": {"nets/net", true}, "./nets/net": {"nets/net", true}, "nets/net/": {"nets/net", true}, ".//nets/./net//.": {"nets/net", true},
		".": {".", true}, "./": {".", true}, "././/": {".", true}, odd: {odd, true},
		"nets": {"nets", false}, "new/": {"new", false},
	} {
		f := newFake(t)
		j := newJob(t, clean(t, pr), f.install())
		j.project = project
		r := j.run()
		calls := f.calls()
		dir := filepath.Join(pr.workspace, c.folder)
		if !r.passed() || !strings.HasPrefix(calls[0], "test --dir "+dir+" --engine") {
			t.Errorf("%q: %v, tailsuite was run as %q\n%v", project, r.outcome, calls, r.log)
			continue
		}
		if ran := len(calls) == 2; ran != c.compares || ran && !strings.HasPrefix(calls[1], "diff --dir "+dir+" --base "+pr.base) || strings.Contains(r.summary, "nothing to compare with") == ran {
			t.Errorf("%q: tailsuite was run as %q, and the page is %q", project, calls, r.summary)
		}
	}
}

func TestActionRefusesOtherEvents(t *testing.T) {
	pr := normalPR(t)
	for name, env := range map[string][2]string{
		"pull_request_target": {"GITHUB_EVENT_NAME", "pull_request_target"}, "push": {"GITHUB_EVENT_NAME", "push"},
		"workflow_run": {"GITHUB_EVENT_NAME", "workflow_run"}, "no event": {"GITHUB_EVENT_NAME", ""}, "macOS": {"RUNNER_OS", "macOS"},
	} {
		f := newFake(t)
		j := newJob(t, pr, f.install())
		j.env[env[0]] = env[1]
		stopped(t, name, j.run(), f, "The Action ")
	}
}

// stopped checks that the job ended before anything was installed, and said
// why.
func stopped(t *testing.T, name string, r result, f *fake, says string) {
	t.Helper()
	if r.outcome["install"] != "failure" || r.outcome["test"] != "skipped" || r.outcome["diff"] != "skipped" || len(f.calls()) != 0 {
		t.Errorf("%s: %v, and tailsuite was run as %q", name, r.outcome, f.calls())
	}
	if strings.Contains(r.log["install"], "stand-in for") {
		t.Errorf("%s: it was installed first: %s", name, r.log["install"])
	}
	if !strings.Contains(r.summary, says) || !strings.Contains(strings.Join(r.commands, "\n"), says) {
		t.Errorf("%s: want %q on the page and as an error: %q, %q", name, says, r.summary, r.commands)
	}
}

func TestActionRefusesProjectOutsideWorkspace(t *testing.T) {
	outside := realTemp(t)
	synthetic("net")(outside)
	pr := openPR(t, "2", synthetic("net"), func(dir string) {
		for name, target := range map[string]string{"away": filepath.Join(outside, "net"), "up": "../..", "home": "/", "nowhere": "gone"} {
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	})
	for project, says := range map[string]string{
		"away": "is a symlink", "up": "is a symlink", "home": "is a symlink",
		"..": "without ..", "net/../..": "without ..", "net/../net": "without ..", "missing/../net": "without ..",
		"nowhere": "no folder where", "net/lab.yaml": "no folder where", "missing": "no folder where", "$(touch pwned)": "no folder where",
		outside: "not an absolute path", "": "is empty", "net\n::add-mask::x": "can't be printed",
	} {
		f := newFake(t)
		j := newJob(t, pr, f.install())
		j.project = project
		stopped(t, fmt.Sprintf("%q", project), j.run(), f, says)
	}
}

func TestActionRefusesCommittedState(t *testing.T) {
	outside := realTemp(t)
	for name, plant := range map[string]func(p string) error{
		"a folder":         func(p string) error { return os.MkdirAll(filepath.Join(p, "x"), 0o700) },
		"a link":           func(p string) error { return os.Symlink(outside, p) },
		"a link to a void": func(p string) error { return os.Symlink("gone", p) },
	} {
		f := newFake(t)
		pr := openPR(t, "2", synthetic("net"), func(dir string) {
			p := filepath.Join(dir, "net", ".tailsuite")
			if err := plant(p); err != nil {
				t.Fatal(err)
			}
			if name == "a folder" {
				write(t, filepath.Join(p, "lab.json"), "{}")
			}
		})
		stopped(t, name, newJob(t, pr, f.install()).run(), f, "already has a .tailsuite")
	}
}

func TestActionRefusesAFalseBase(t *testing.T) {
	t.Run("another commit is checked out", func(t *testing.T) {
		pr, f := normalPR(t), newFake(t)
		git(t, pr.workspace, "checkout", "-q", "HEAD^2")
		stopped(t, "HEAD^2", newJob(t, pr, f.install()).run(), f, "isn't this pull request's merge commit")
	})
	for name, parents := range map[string]int{"one parent": 1, "three parents": 3} {
		t.Run(name, func(t *testing.T) {
			pr, f := normalPR(t), newFake(t)
			args := []string{"commit-tree", "HEAD^{tree}", "-m", "parent 1\n\nparent 2"}
			for range parents {
				// Each parent has to be a commit of its own.
				args = append(args, "-p", git(t, pr.workspace, append(args, "-m", fmt.Sprint(len(args)))...))
			}
			pr.merge = git(t, pr.workspace, args...)
			git(t, pr.workspace, "checkout", "-q", pr.merge)
			stopped(t, name, newJob(t, pr, f.install()).run(), f, "isn't a merge into the base")
		})
	}
	t.Run("the checkout is too shallow", func(t *testing.T) {
		pr, f := openPR(t, "1", synthetic("net"), nothing), newFake(t)
		stopped(t, "depth 1", newJob(t, pr, f.install()).run(), f, "Set fetch-depth: 2")
	})
	// A folder can hold what makes git take it for a repository of its own,
	// where any commit ID leads to what its author wants.
	t.Run("the project is a repository in disguise", func(t *testing.T) {
		f := newFake(t)
		pr := openPR(t, "2", synthetic("net"), func(dir string) {
			net := filepath.Join(dir, "net")
			git(t, dir, "init", "-q", "--bare", net)
			git(t, dir, "--git-dir="+net, "config", "core.bare", "false")
			git(t, dir, "--git-dir="+net, "config", "core.worktree", ".")
			write(t, filepath.Join(net, "objects", "keep"), "")
			// It has this job's commit and the real repository's objects.
			// Only the folder differs: git would look for the base's project
			// at the top, find none, and leave nothing to compare with.
			write(t, filepath.Join(net, "HEAD"), "ref: refs/heads/x\n")
			write(t, filepath.Join(net, "objects", "info", "alternates"), "../../.git/objects\n")
			if err := os.Symlink("../../../.git/HEAD", filepath.Join(net, "refs", "heads", "x")); err != nil {
				t.Fatal(err)
			}
		})
		// Without the scripts' setting, git does take it for one.
		if got := git(t, filepath.Join(pr.workspace, "net"), "rev-parse", "--absolute-git-dir"); got != filepath.Join(pr.workspace, "net") {
			t.Fatalf("the folder isn't a repository: %s", got)
		}
		if got := git(t, filepath.Join(pr.workspace, "net"), "rev-parse", "HEAD"); got != pr.merge {
			t.Fatalf("the folder's commit is %s, not the merge commit", got)
		}
		stopped(t, "disguise", newJob(t, pr, f.install()).run(), f, "isn't in a git checkout")
	})
	t.Run("a replaced commit isn't followed", func(t *testing.T) {
		pr, f := normalPR(t), newFake(t)
		fake := git(t, pr.workspace, "commit-tree", "HEAD^{tree}", "-p", "HEAD^2", "-p", "HEAD^1", "-m", "swapped")
		git(t, pr.workspace, "replace", pr.merge, fake)
		if r := newJob(t, pr, f.install()).run(); !r.passed() || !strings.Contains(strings.Join(f.calls(), "\n"), "--base "+pr.base) {
			t.Errorf("%v: %q, want the base %s", r.outcome, f.calls(), pr.base)
		}
	})
}

func TestActionStopsWorkflowCommands(t *testing.T) {
	pr, f := normalPR(t), newFake(t)
	const hostile = "::add-mask::laptop\n  ::error::forged\n##[add-mask]laptop\nx ##[error]forged\n" +
		"::stop-commands::mine\n::mine::\n::set-output name=x::y\r::add-mask::laptop\n::00000000000000000000000000000000::\n::add-mask::again"
	f.answer("test", 1, hostile, "TEST PAGE\n")
	f.answer("diff", 3, hostile, "")
	r := newJob(t, pr, f.install()).run() // run fails the test for any command that isn't the scripts' own
	tokens := map[string]bool{}
	for _, c := range r.commands {
		if token, ok := strings.CutPrefix(c, "::stop-commands::"); ok {
			tokens[token] = true
		}
	}
	// Two steps, each with a token of its own, and after each the script's
	// own error is heard again.
	if len(tokens) != 2 || strings.Count(strings.Join(r.commands, "\n"), "::error title=tailsuite::") != 2 {
		t.Errorf("the commands are %q", r.commands)
	}
	if n := len(commands(hostile)); n == 0 {
		t.Error("this test's commands wouldn't be acted on anyway")
	}
}

// Only what's downloaded and verified ever runs.
func TestActionStopsWhenInstallFails(t *testing.T) {
	pr, f := normalPR(t), newFake(t)
	r := newJob(t, pr, f.install()+"echo 'the signature is wrong' >&2\nexit 1\n").run()
	if r.outcome["install"] != "failure" || r.outcome["test"] != "skipped" || r.outcome["diff"] != "skipped" || len(f.calls()) != 0 {
		t.Errorf("%v, and tailsuite was run as %q", r.outcome, f.calls())
	}
	if !strings.Contains(r.summary, "couldn't be installed and verified, so nothing was tested") {
		t.Errorf("the page is %q", r.summary)
	}
}

func TestActionVersionIsExact(t *testing.T) {
	if v := read(t, repoFile(t, "action", "version")); !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+\n$`).MatchString(v) {
		t.Errorf("action/version is %q", v)
	}
	pr := normalPR(t)
	for _, v := range []string{"", "latest", "v1", "v1.2", "v1.2.3-rc.1", "1.2.3", "v1.2.3 ", "v1.2.3\nv1.2.4", "main", "v1.2.3;id"} {
		f := newFake(t)
		j := newJob(t, pr, f.install())
		write(t, filepath.Join(j.action, "version"), v+"\n")
		stopped(t, fmt.Sprintf("%q", v), j.run(), f, "doesn't name one exact release")
	}
	// The installer is told to trust no cosign that's on the runner.
	if !regexp.MustCompile(`(?m)^TAILSUITE_COSIGN=pinned .* sh "\$home/install\.sh"`).MatchString(read(t, repoFile(t, "action", "install.sh"))) {
		t.Error("action/install.sh doesn't pin cosign")
	}
}

// Text from a pull request reaches a script only as a variable.
func TestActionRunHasNoExpressions(t *testing.T) {
	a := loadAction(t, repoFile(t, "action"))
	if len(a.Runs.Steps) != 3 {
		t.Fatalf("%d steps", len(a.Runs.Steps))
	}
	for _, s := range a.Runs.Steps {
		if strings.Contains(s.Run, "${{") || strings.Contains(s.Shell, "${{") || strings.Contains(s.Name, "${{") {
			t.Errorf("step %s has an expression in its script: %s", s.ID, s.Run)
		}
		if s.Uses != "" {
			t.Errorf("step %s uses %s: the Action uses no other", s.ID, s.Uses)
		}
	}
	if len(a.Inputs) != 1 || a.Inputs["project"].Default != "." {
		t.Errorf("the inputs are %+v, want project alone", a.Inputs)
	}
	for _, name := range []string{"install.sh", "run.sh"} {
		script := read(t, repoFile(t, "action", name))
		for _, v := range regexp.MustCompile(`GITHUB_[A-Z_]+`).FindAllString(script, -1) {
			switch v {
			case "GITHUB_SHA", "GITHUB_EVENT_NAME", "GITHUB_WORKSPACE", "GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE":
			default:
				t.Errorf("%s reads %s", name, v)
			}
		}
	}
}

func userWorkflow(t *testing.T) (string, map[string]any) {
	t.Helper()
	out, err := release.RenderUserWorkflow([]byte(read(t, repoFile(t, "action", "tailsuite-pr.yml.in"))), "v1.2.3", strings.Repeat("0123456789", 4))
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	if err := yaml.Unmarshal(out, &w); err != nil {
		t.Fatal(err)
	}
	return string(out), w
}

// The file users copy: every pull request, forks' too, with a token that
// only reads.
func TestWorkflowPermissions(t *testing.T) {
	text, w := userWorkflow(t)
	if w["on"] != "pull_request" {
		t.Errorf("on: %v, want pull_request with no filter", w["on"])
	}
	if p, ok := w["permissions"].(map[string]any); !ok || len(p) != 1 || p["contents"] != "read" {
		t.Errorf("permissions: %v, want contents: read alone", w["permissions"])
	}
	text = regexp.MustCompile(`(?m)^ *#.*\n`).ReplaceAllString(text, "")
	if strings.Count(text, "permissions:") != 1 || strings.Contains(text, "secrets.") || strings.Contains(text, "github.token") || strings.Contains(text, "pull_request_target") || strings.Contains(text, "run:") {
		t.Errorf("the workflow file:\n%s", text)
	}
	jobs, _ := w["jobs"].(map[string]any)
	j, _ := jobs["tailsuite"].(map[string]any)
	if len(jobs) != 1 || j["timeout-minutes"] != 30 || j["runs-on"] != "ubuntu-24.04" {
		t.Errorf("jobs: %v", jobs)
	}
	steps, _ := j["steps"].([]any)
	first, _ := steps[0].(map[string]any)
	with, _ := first["with"].(map[string]any)
	if len(steps) != 2 || with["fetch-depth"] != 2 || with["persist-credentials"] != false || len(with) != 2 {
		t.Errorf("steps: %v", steps)
	}
	if n := strings.Count(text, "${{"); n != 1 || !strings.Contains(text, "group: tailsuite-${{ github.ref }}\n") {
		t.Errorf("%d expressions, want the concurrency group's alone", n)
	}
}

func TestUsesArePinned(t *testing.T) {
	text, _ := userWorkflow(t)
	pinned := regexp.MustCompile(`^\s*- uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	n := 0
	for _, file := range []string{text, read(t, repoFile(t, "action", "action.yml"))} {
		for _, line := range strings.Split(file, "\n") {
			if !regexp.MustCompile(`^\s*(?:- )?uses:`).MatchString(line) {
				continue
			}
			n++
			if !pinned.MatchString(line) {
				t.Errorf("not pinned by commit, with its version: %s", line)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d uses:, want the checkout and the Action", n)
	}
}
