package ghaction

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// actionFile is what action.yml may hold. Any other key is an error, so a
// step can't gain one that this harness would ignore.
type actionFile struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Inputs      map[string]struct {
		Description string `yaml:"description"`
		Default     string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Using string `yaml:"using"`
		Steps []step `yaml:"steps"`
	} `yaml:"runs"`
}

type step struct {
	Name  string            `yaml:"name"`
	ID    string            `yaml:"id"`
	If    string            `yaml:"if"`
	Uses  string            `yaml:"uses"`
	Shell string            `yaml:"shell"`
	Env   map[string]string `yaml:"env"`
	Run   string            `yaml:"run"`
}

func repoFile(t testing.TB, name ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(append([]string{"..", ".."}, name...)...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func read(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func write(t testing.TB, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadAction(t testing.TB, dir string) actionFile {
	t.Helper()
	var a actionFile
	dec := yaml.NewDecoder(strings.NewReader(read(t, filepath.Join(dir, "action.yml"))))
	dec.KnownFields(true)
	if err := dec.Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

// job is one job on a pull request that runs the Action.
type job struct {
	t *testing.T
	// action is the folder that holds the Action's own files, as a runner
	// downloads them: beside scripts/, and away from the workspace.
	action string
	// workspace is the checkout, and sha GitHub's merge commit.
	workspace, sha string
	temp           string
	project        string
	env            map[string]string
}

// newJob copies the Action, and puts install in place of the script that
// installs a release: everything else is what users run. An empty install
// leaves that one too.
func newJob(t *testing.T, pr pullRequest, install string) *job {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the Action runs on Linux only")
	}
	root := realTemp(t)
	j := &job{t: t, action: filepath.Join(root, "actions", "action"), workspace: pr.workspace, sha: pr.merge, temp: filepath.Join(root, "runner temp"), project: "net", env: map[string]string{
		"GITHUB_EVENT_NAME": "pull_request", "RUNNER_OS": "Linux",
		// What a pull request's author picks. The scripts read none of it.
		"GITHUB_HEAD_REF": hostileBranch, "GITHUB_REF": "refs/pull/1/merge", "GITHUB_ACTOR": "synthetic",
	}}
	if err := os.MkdirAll(j.temp, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"action.yml", "version", "install.sh", "run.sh"} {
		write(t, filepath.Join(j.action, name), read(t, repoFile(t, "action", name)))
	}
	if install == "" {
		install = read(t, repoFile(t, "scripts", "install.sh.in"))
	}
	write(t, filepath.Join(root, "actions", "scripts", "install.sh.in"), install)
	return j
}

func realTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// installs is an install script that puts one binary where the real one puts
// the release's.
func installs(bin string) string {
	return "#!/bin/sh\nset -eu\nVERSION=\"@TAILSUITE_VERSION@\"\necho \"stand-in for $VERSION\"\n" +
		"mkdir -p \"$TAILSUITE_INSTALL_DIR\"\ncp -- '" + bin + "' \"$TAILSUITE_INSTALL_DIR/tailsuite\"\nchmod 0755 \"$TAILSUITE_INSTALL_DIR/tailsuite\"\n"
}

// result is what a job leaves for people to see.
type result struct {
	// outcome is each step's, by ID: success, failure or skipped.
	outcome map[string]string
	log     map[string]string
	// commands are the lines the runner would act on.
	commands []string
	summary  string
}

func (r result) passed() bool {
	for _, o := range r.outcome {
		if o == "failure" {
			return false
		}
	}
	return true
}

const (
	inputProject = "${{ inputs.project }}"
	ifInstalled  = "${{ !cancelled() && steps.install.outcome == 'success' }}"
)

// run runs the Action's steps in order. An expression it doesn't know is an
// error, never a guess.
func (j *job) run() result {
	j.t.Helper()
	a := loadAction(j.t, j.action)
	if a.Runs.Using != "composite" {
		j.t.Fatalf("using: %q", a.Runs.Using)
	}
	res := result{outcome: map[string]string{}, log: map[string]string{}}
	failed := false
	for _, s := range a.Runs.Steps {
		if s.ID == "" || s.Uses != "" || s.Shell != "bash" || s.Run == "" {
			j.t.Fatalf("step %q isn't a bash script with an ID: %+v", s.Name, s)
		}
		var start bool
		switch s.If {
		case "":
			start = !failed
		case ifInstalled:
			start = res.outcome["install"] == "success"
		default:
			j.t.Fatalf("step %s has an if: this harness doesn't know: %s", s.ID, s.If)
		}
		if !start {
			res.outcome[s.ID] = "skipped"
			continue
		}
		log, summary, ok := j.step(s)
		res.log[s.ID], res.summary = log, res.summary+summary
		res.commands = append(res.commands, commands(log)...)
		res.outcome[s.ID] = "success"
		if !ok {
			res.outcome[s.ID], failed = "failure", true
		}
	}
	scripts := read(j.t, filepath.Join(j.action, "install.sh")) + read(j.t, filepath.Join(j.action, "run.sh"))
	version := strings.TrimSpace(read(j.t, filepath.Join(j.action, "version")))
	for _, c := range res.commands {
		message, isError := strings.CutPrefix(c, "::error title=tailsuite::")
		if version != "" {
			message = strings.ReplaceAll(message, version, "$version")
		}
		if isError && message != "" && strings.Contains(scripts, message) {
			continue // word for word what a script says
		}
		if !tokenCommand.MatchString(c) {
			j.t.Errorf("the runner would act on %q", c)
		}
	}
	return res
}

func (j *job) step(s step) (log, summary string, ok bool) {
	j.t.Helper()
	files := realTemp(j.t)
	script := filepath.Join(files, "script.sh")
	write(j.t, script, s.Run)
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.Getenv("TMPDIR"),
		"GITHUB_ACTIONS=true", "CI=true", "GITHUB_ACTION_PATH=" + j.action, "GITHUB_WORKSPACE=" + j.workspace,
		"GITHUB_SHA=" + j.sha, "RUNNER_TEMP=" + j.temp,
	}
	for _, name := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "SSL_CERT_FILE", "NIX_SSL_CERT_FILE"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	for k, v := range j.env {
		env = append(env, k+"="+v)
	}
	runnerFiles := []string{"GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"}
	for _, name := range runnerFiles {
		write(j.t, filepath.Join(files, name), "")
		env = append(env, name+"="+filepath.Join(files, name))
	}
	for k, v := range s.Env {
		if v == inputProject {
			v = j.project
		} else if strings.Contains(v, "${{") {
			j.t.Fatalf("step %s has an expression this harness doesn't know: %s", s.ID, v)
		}
		env = append(env, k+"="+v)
	}
	// The runner's own line for shell: bash.
	cmd := exec.CommandContext(j.t.Context(), "bash", "--noprofile", "--norc", "-e", "-o", "pipefail", script) //nolint:gosec // G204: the Action's own step
	cmd.Dir, cmd.Env = j.workspace, env
	out, err := cmd.CombinedOutput()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		j.t.Fatal(err)
	}
	for _, name := range runnerFiles[:4] {
		if got := read(j.t, filepath.Join(files, name)); got != "" {
			j.t.Errorf("step %s wrote %q to %s", s.ID, got, name)
		}
	}
	return string(out), read(j.t, filepath.Join(files, "GITHUB_STEP_SUMMARY")), err == nil
}

var (
	command = regexp.MustCompile(`^\s*::([^:\s]+)(?:\s[^:]*)?::`)
	oldForm = regexp.MustCompile(`##\[[^\]]+\]`)
	// tokenCommand stops the runner's commands, or lets them resume.
	tokenCommand = regexp.MustCompile(`^(?:::stop-commands::[0-9a-f]{32}|::[0-9a-f]{32}::)$`)
)

// commands are the lines of a log that a runner acts on: a workflow command,
// in the new form or the old, unless commands are stopped. Then only the
// token that stopped them counts.
func commands(log string) []string {
	var out []string
	token := ""
	for _, line := range strings.FieldsFunc(log, func(r rune) bool { return r == '\n' || r == '\r' }) {
		m := command.FindStringSubmatch(line)
		switch {
		case token != "":
			if m != nil && m[1] == token {
				token = ""
				out = append(out, line)
			}
		case m != nil:
			if rest, ok := strings.CutPrefix(line, "::stop-commands::"); ok {
				token = rest
			}
			out = append(out, line)
		case oldForm.MatchString(line):
			out = append(out, line)
		}
	}
	return out
}

// pullRequest is a synthetic one, checked out as the workflow file does.
type pullRequest struct {
	workspace   string
	base, merge string
}

// hostileBranch is a name git takes. It takes none with a colon or a space.
const hostileBranch = "x$(touch${IFS}pwned)`touch${IFS}pwned`;</pre><img/src=x>"

// git runs git as a synthetic person with no config of their own.
func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.com", "-c", "protocol.file.allow=always"}, args...)...) //nolint:gosec // G204: this test's own arguments
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "GIT_") }), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func commitAll(t testing.TB, dir string) {
	t.Helper()
	// From an empty index: git keeps the files of a folder that has become a
	// submodule, and the other way round.
	git(t, dir, "read-tree", "--empty")
	git(t, dir, "add", "-A", "-f")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "synthetic </pre> ::add-mask::laptop")
}

// openPR commits what base writes, then what head changes on a branch of its
// own, and merges the two as GitHub does. The workspace has the merge commit,
// fetched to the depth given.
func openPR(t *testing.T, depth string, base, head func(dir string)) pullRequest {
	t.Helper()
	root := realTemp(t)
	origin, workspace := filepath.Join(root, "origin"), filepath.Join(root, "work space")
	for _, dir := range []string{origin, workspace} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "init", "-q", "-b", "main")
	}
	write(t, filepath.Join(origin, "README.md"), "Synthetic.\n")
	base(origin)
	commitAll(t, origin)
	git(t, origin, "checkout", "-q", "-b", hostileBranch)
	head(origin)
	commitAll(t, origin)
	// Nothing of the branch stays behind, a submodule's own .git included.
	entries, err := os.ReadDir(origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != ".git" {
			remove(t, e.Name())(origin)
		}
	}
	git(t, origin, "checkout", "-q", "-f", "main")
	// main moves on after the branch, so the base isn't where it forked.
	write(t, filepath.Join(origin, "README.md"), "Synthetic, and newer.\n")
	git(t, origin, "commit", "-q", "-a", "-m", "Newer")
	pr := pullRequest{workspace: workspace, base: git(t, origin, "rev-parse", "HEAD")}
	git(t, origin, "merge", "-q", "--no-ff", "-m", "Merge", hostileBranch)
	pr.merge = git(t, origin, "rev-parse", "HEAD")
	git(t, workspace, "fetch", "-q", "--depth", depth, "file://"+origin, "main")
	git(t, workspace, "checkout", "-q", "--detach", pr.merge)
	return pr
}
