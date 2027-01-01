package scripts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// What journey.yml's integration job has to say (decision 0064). A change to
// one of these is a change to what every pull request must pass.
const (
	journeyOn = `{"pull_request":{"types":["opened","synchronize","reopened","ready_for_review"]},"workflow_dispatch":null}`
	// Jobs of one name would show as one in `gh pr checks`.
	integrationName   = "Integration (${{ matrix.part }})"
	integrationIf     = "github.event_name == 'workflow_dispatch' || github.event.pull_request.draft == false"
	integrationRunsOn = "ubuntu-24.04"
	integrationRun    = `nix develop .#ci --command bash scripts/integration.sh "$PART" -timeout 10m`
	module            = "github.com/bulkhead-labs/tailsuite"
)

// The actions the job uses, in order. Another one, or another version, could
// check out other code or set GOFLAGS.
var integrationUses = []string{
	"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
	"cachix/install-nix-action@13d8dd58da0234aa297dedd986986ccb8e7f3e24",
}

// TestEveryTestRunsInOneJob checks that journey.yml's integration jobs choose
// every test between them, and none twice. 0064 says what it doesn't read. It
// has no build tag, so it runs on every push to a pull request, and it reads
// the tagged tests without building them.
func TestEveryTestRunsInOneJob(t *testing.T) {
	for _, problem := range checkParts(t, "..") {
		t.Error(problem)
	}
}

// integrationJob has every setting the job may have. Reading it fails on any
// other: a matrix `include`, `continue-on-error`, `needs`, a step's `if`, …
// The values that workflowParts neither holds nor returns are the time limit,
// fail-fast, persist-credentials and the steps' names: none can turn a failure
// green.
type integrationJob struct {
	Name     string `yaml:"name"`
	If       string `yaml:"if"`
	RunsOn   string `yaml:"runs-on"`
	Timeout  int    `yaml:"timeout-minutes"`
	Strategy struct {
		FailFast bool `yaml:"fail-fast"`
		Matrix   struct {
			Part []string `yaml:"part"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []struct {
		Name string `yaml:"name"`
		Uses string `yaml:"uses"`
		With struct {
			PersistCredentials bool `yaml:"persist-credentials"`
		} `yaml:"with"`
		Env map[string]string `yaml:"env"`
		Run string            `yaml:"run"`
	} `yaml:"steps"`
}

// checkParts says what is wrong with how the module at root splits its
// integration tests, and what workflowParts finds.
func checkParts(t *testing.T, root string) []string {
	t.Helper()
	parts, problems := workflowParts(t, root)
	tests := testFunctions(t, root)
	runsIn := map[string]map[string][]string{} // package, test, parts
	for pkg := range tests {
		runsIn[pkg] = map[string][]string{}
	}
	for _, part := range parts {
		out, status := runScript(t, root, "--list", part, "-timeout", "10m")
		if status != 0 {
			problems = append(problems, fmt.Sprintf("part %s: %s", part, strings.TrimSpace(out)))
			continue
		}
		sel, err := readSelection(strings.Split(strings.TrimSpace(out), "\n"))
		if err != nil {
			problems = append(problems, fmt.Sprintf("part %s: %v", part, err))
			continue
		}
		for _, pkg := range sel.packages {
			names, ok := tests[pkg]
			if !ok {
				problems = append(problems, fmt.Sprintf("part %s: there is no package %s", part, pkg))
				continue
			}
			for _, name := range slices.Concat(sel.run, sel.skip) {
				if !slices.Contains(names, name) {
					problems = append(problems, fmt.Sprintf("part %s: %s has no test %s", part, pkg, name))
				}
			}
			for _, name := range names {
				if (sel.run == nil || slices.Contains(sel.run, name)) && !slices.Contains(sel.skip, name) {
					runsIn[pkg][name] = append(runsIn[pkg][name], part)
				}
			}
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(tests)) {
		var none []string
		for _, name := range tests[pkg] {
			switch in := runsIn[pkg][name]; len(in) {
			case 0:
				none = append(none, name)
			case 1:
			default:
				problems = append(problems, fmt.Sprintf("%s: %s is in %d parts: %s", pkg, name, len(in), strings.Join(in, ", ")))
			}
		}
		if len(none) > 0 {
			problems = append(problems, fmt.Sprintf("%s: in no part: %s", pkg, strings.Join(none, ", ")))
		}
	}
	return problems
}

// workflowParts reads the parts from journey.yml, and says what in its `on` or
// its integration job could keep one from running, or hide that it failed. It
// doesn't read the other jobs.
func workflowParts(t *testing.T, root string) (parts, problems []string) {
	t.Helper()
	var workflow map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(read(t, filepath.Join(root, ".github", "workflows", "journey.yml"))), &workflow); err != nil {
		t.Fatal(err)
	}
	for _, key := range slices.Sorted(maps.Keys(workflow)) {
		// `env` could set GOFLAGS, and `defaults` the shell. `on` is read below.
		// `permissions` and `concurrency` can only make a run fail or be
		// cancelled, and neither is green.
		if !slices.Contains([]string{"name", "on", "permissions", "concurrency", "jobs"}, key) {
			problems = append(problems, fmt.Sprintf("journey.yml: this test doesn't know what %q does to the integration job", key))
		}
	}
	node := workflow["on"]
	var on any
	if err := node.Decode(&on); err != nil {
		t.Fatal(err)
	}
	if got, err := json.Marshal(on); err != nil || string(got) != journeyOn {
		problems = append(problems, fmt.Sprintf("journey.yml: on is %s, want %s", got, journeyOn))
	}
	var jobs map[string]yaml.Node
	node = workflow["jobs"]
	if err := node.Decode(&jobs); err != nil {
		t.Fatal(err)
	}
	node = jobs["integration"]
	text, err := yaml.Marshal(&node)
	if err != nil {
		t.Fatal(err)
	}
	var job integrationJob
	strict := yaml.NewDecoder(bytes.NewReader(text))
	strict.KnownFields(true)
	if err := strict.Decode(&job); err != nil {
		problems = append(problems, fmt.Sprintf("journey.yml: the integration job has a setting this test doesn't know: %v", err))
	}
	for _, held := range []struct{ key, got, want string }{
		{"name", job.Name, integrationName},
		{"if", job.If, integrationIf},
		{"runs-on", job.RunsOn, integrationRunsOn},
	} {
		if held.got != held.want {
			problems = append(problems, fmt.Sprintf("journey.yml: the integration job's %s is %q, want %q", held.key, held.got, held.want))
		}
	}
	runs := 0
	var uses []string
	for _, step := range job.Steps {
		if step.Run == "" {
			uses = append(uses, step.Uses)
			// This test doesn't know what a variable does to an action.
			if len(step.Env) > 0 {
				problems = append(problems, fmt.Sprintf("journey.yml: the integration job gives %s the env %q, want none", step.Uses, step.Env))
			}
			continue
		}
		runs++
		if step.Run != integrationRun {
			problems = append(problems, fmt.Sprintf("journey.yml: the integration job runs %q, want %q", step.Run, integrationRun))
		}
		if !maps.Equal(step.Env, map[string]string{"PART": "${{ matrix.part }}"}) {
			problems = append(problems, fmt.Sprintf("journey.yml: the integration step's env is %q, want only PART, from the matrix", step.Env))
		}
	}
	if runs != 1 {
		problems = append(problems, fmt.Sprintf("journey.yml: the integration job has %d run steps, want 1", runs))
	}
	if !slices.Equal(uses, integrationUses) {
		problems = append(problems, fmt.Sprintf("journey.yml: the integration job uses %q, want %q", uses, integrationUses))
	}
	return job.Strategy.Matrix.Part, problems
}

// selection is what a part's `go test` arguments choose. A nil run is every
// test.
type selection struct{ run, skip, packages []string }

// wholeNames is the only pattern a part may use. Anchored and with no "/", it
// chooses a test with all its subtests, so -run and -skip are exact opposites.
var wholeNames = regexp.MustCompile(`^\^\((\w+(?:\|\w+)*)\)\$$`)

// readSelection reads the arguments that integration.sh --list prints. Any it
// doesn't know could change which tests run, so it fails on those.
func readSelection(args []string) (selection, error) {
	var sel selection
	fixed := strings.Join([]string{"-v", "-count=1", "-p", "1", "-tags", "integration", "-timeout", "10m"}, "\n")
	rest, ok := strings.CutPrefix(strings.Join(args, "\n"), fixed+"\n")
	if !ok {
		return sel, fmt.Errorf("its arguments are %q, want them to start with %q", args, strings.Fields(fixed))
	}
	args = strings.Split(rest, "\n")
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] != "-run" && args[0] != "-skip") || len(args) < 2 {
			return sel, fmt.Errorf("this test doesn't know what %s does to the tests", args[0])
		}
		m := wholeNames.FindStringSubmatch(args[1])
		if m == nil {
			return sel, fmt.Errorf("%s %q isn't of the form ^(TestOne|TestTwo)$", args[0], args[1])
		}
		if names := strings.Split(m[1], "|"); args[0] == "-run" {
			sel.run = names
		} else {
			sel.skip = names
		}
		args = args[2:]
	}
	for _, pkg := range args {
		if !strings.HasPrefix(pkg, module+"/") {
			return sel, fmt.Errorf("%q isn't one of the module's packages", pkg)
		}
	}
	sel.packages = args
	return sel, nil
}

// testFunctions lists what `go test -tags integration` runs in each package of
// the module at root: tests, the seeds of fuzz tests, and examples with output.
func testFunctions(t *testing.T, root string) map[string][]string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-tags", "integration", "-json=ImportPath,Dir,TestGoFiles,XTestGoFiles", "./...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	tests := map[string][]string{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var pkg struct {
			ImportPath, Dir           string
			TestGoFiles, XTestGoFiles []string
		}
		if err := dec.Decode(&pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		tests[pkg.ImportPath] = nil
		for _, name := range slices.Concat(pkg.TestGoFiles, pkg.XTestGoFiles) {
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(pkg.Dir, name), nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			for _, function := range functionsIn(file) {
				// A package and its _test package may each have a test of one
				// name. A part runs both or neither, so they count as one.
				if !slices.Contains(tests[pkg.ImportPath], function) {
					tests[pkg.ImportPath] = append(tests[pkg.ImportPath], function)
				}
			}
		}
	}
	return tests
}

// functionsIn follows cmd/go's own rules for what a test file has to run.
func functionsIn(file *ast.File) []string {
	var names []string
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil {
			continue
		}
		name := f.Name.Name
		if hasPrefixWord(name, "Test") && (name != "TestMain" || !takesM(f)) || hasPrefixWord(name, "Fuzz") {
			names = append(names, name)
		}
	}
	for _, example := range doc.Examples(file) {
		if example.Output != "" || example.EmptyOutput {
			names = append(names, "Example"+example.Name)
		}
	}
	return names
}

// hasPrefixWord says whether name is prefix, or prefix and then anything but a
// lower-case letter: Testify isn't a test.
func hasPrefixWord(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	r, _ := utf8.DecodeRuneInString(rest)
	return ok && (rest == "" || !unicode.IsLower(r))
}

// takesM tells the TestMain that runs the tests from a test of that name.
func takesM(f *ast.FuncDecl) bool {
	if len(f.Type.Params.List) != 1 {
		return false
	}
	ptr, ok := f.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := ptr.X.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == "M"
	case *ast.Ident:
		return x.Name == "M"
	}
	return false
}

// runScript runs the integration.sh of the module at root, and gives its
// output and exit status.
func runScript(t *testing.T, root string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{"scripts/integration.sh"}, args...)...) //nolint:gosec // G204: this test's own arguments
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// madeUp is a made-up module with this repo's own script and workflow, and
// tests that do next to nothing: those the script names, and some of each kind.
type madeUp struct {
	t   *testing.T
	dir string
}

const addedTests = `//go:build integration

package added

import (
	"fmt"
	"testing"
)

func TestAdded(t *testing.T) { t.Run("sub", func(t *testing.T) {}) }

func FuzzAdded(f *testing.F) { f.Add(1); f.Fuzz(func(t *testing.T, n int) {}) }

func Example_runs() {
	fmt.Println("ran")
	// Output: ran
}

func Example_onlyShown() { panic("an example with no output comment never runs") }

func Testify() {}

func TestMain(m *testing.M) { m.Run() }
`

func newMadeUp(t *testing.T) *madeUp {
	t.Helper()
	m := &madeUp{t: t, dir: t.TempDir()}
	m.write("go.mod", "module "+module+"\n\ngo 1.27.0\n")
	m.write("scripts/integration.sh", read(t, "integration.sh"))
	m.write(".github/workflows/journey.yml", read(t, "../.github/workflows/journey.yml"))
	m.write("internal/agentbin/agentbin.go", "package agentbin\n")
	for pkg, part := range map[string]string{"cmd/tailsuite": "cli-1", "internal/runner": "runner-1", "internal/engine/headscale": "headscale-1"} {
		out, status := runScript(t, "..", "--list", part, "-timeout", "10m")
		sel, err := readSelection(strings.Split(strings.TrimSpace(out), "\n"))
		if status != 0 || err != nil {
			t.Fatalf("part %s: %v\n%s", part, err, out)
		}
		m.write(pkg+"/named_test.go", testFile(sel.run...))
		m.write(pkg+"/other_test.go", testFile("TestOther"))
	}
	m.write("internal/added/added_test.go", addedTests)
	m.write("internal/added/outside_test.go", strings.Replace(testFile("TestAdded"), "package p\n", "package added_test\n", 1))
	return m
}

func testFile(names ...string) string {
	var b strings.Builder
	b.WriteString("package p\n\nimport \"testing\"\n")
	for _, name := range names {
		fmt.Fprintf(&b, "\nfunc %s(t *testing.T) {}\n", name)
	}
	return b.String()
}

func (m *madeUp) write(name, content string) {
	m.t.Helper()
	path := filepath.Join(m.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

// change replaces the first place that has the text. Where several jobs of
// journey.yml have it, that's in the integration job, which comes first.
func (m *madeUp) change(name, old, replacement string) {
	m.t.Helper()
	content := read(m.t, filepath.Join(m.dir, filepath.FromSlash(name)))
	if !strings.Contains(content, old) {
		m.t.Fatalf("%s doesn't have %q", name, old)
	}
	m.write(name, strings.Replace(content, old, replacement, 1))
}

func TestALeftOutTestIsReported(t *testing.T) {
	const (
		script   = "scripts/integration.sh"
		workflow = ".github/workflows/journey.yml"
		matrix   = "part: [cli-1, cli-2, runner-1, runner-2, headscale-1, headscale-2, rest]"
		runLine  = `scripts/integration.sh "$PART" -timeout 10m`
		partEnv  = "PART: ${{ matrix.part }}"
	)
	checkout, nix := "uses: "+integrationUses[0], "uses: "+integrationUses[1]
	for _, tc := range []struct {
		name           string
		file, old, new string
		want           []string // each in some problem; none means no problem
	}{
		{name: "nothing changed"},
		{"a new package, and no rest", workflow, ", rest]", "]",
			[]string{module + "/internal/added: in no part: TestAdded, FuzzAdded, Example_runs"}},
		{"a new test, and no second part", workflow, " cli-2,", "",
			[]string{module + "/cmd/tailsuite: in no part: TestOther"}},
		{"a part twice", workflow, " cli-2,", " cli-2, cli-2,",
			[]string{"TestOther is in 2 parts: cli-2, cli-2"}},
		{"a mistyped part", workflow, "headscale-2, rest]", "headscael-2, rest]",
			[]string{"no part is named 'headscael-2'", module + "/internal/engine/headscale: in no part: TestOther"}},
		{"no parts", workflow, matrix, "part: []",
			[]string{"/cmd/tailsuite: in no part: ", "/internal/runner: in no part: ", "/internal/added: in no part: "}},
		{"a matrix with exclude", workflow, matrix, matrix + "\n        exclude: [{part: rest}]", []string{"field exclude not found"}},
		{"a matrix with include", workflow, matrix, matrix + "\n        include: [{part: rest}]", []string{"field include not found"}},

		{"a pattern that names no test", script, "^(TestDiff|", "^(TestDif|",
			[]string{"part cli-1: " + module + "/cmd/tailsuite has no test TestDif", "part cli-2: "}},
		{"a pattern with no anchor", script, "cli='^(TestDiff|", "cli='(TestDiff|",
			[]string{"part cli-1: -run", "part cli-2: -skip"}},
		{"a pattern for a subtest", script, "^(TestDiff|", "^(TestDiff/sub|",
			[]string{"part cli-1: -run", "part cli-2: -skip"}},
		{"a test in two parts", script, `-skip "$cli" `, "",
			[]string{"TestDiff is in 2 parts: cli-1, cli-2"}},
		{"a package taken out of rest", script, `-e "$module/internal/engine/headscale" <<<`, `-e "$module/internal/engine/headscale" -e "$module/internal/added" <<<`,
			[]string{module + "/internal/added: in no part: TestAdded, FuzzAdded, Example_runs"}},
		{"a package that isn't there", script, `-skip "$headscale" "$module/internal/engine/headscale"`, `-skip "$headscale" "$module/internal/engine/headscael"`,
			[]string{"there is no package " + module + "/internal/engine/headscael", "/internal/engine/headscale: in no part: TestOther"}},
		{"a flag that leaves tests out", script, "-tags integration \"$@\"", "-tags integration -short \"$@\"",
			[]string{"part rest: its arguments are"}},

		{"a filter on paths", workflow, "ready_for_review]", "ready_for_review]\n    paths: [docs/**]", []string{"journey.yml: on is"}},
		{"one name for every job", workflow, "name: Integration (${{ matrix.part }})", "name: Integration", []string{"the integration job's name is"}},
		{"another runner", workflow, matrix + "\n    runs-on: ubuntu-24.04", matrix + "\n    runs-on: macos-15", []string{"the integration job's runs-on is"}},
		{"another action", workflow, nix, "uses: actions/setup-go@v6\n      - " + nix, []string{"the integration job uses"}},
		{"another version of an action", workflow, nix, "uses: cachix/install-nix-action@v31", []string{"the integration job uses"}},
		{"a checkout of other code", workflow, "        with:\n", "        with:\n          ref: main\n", []string{"field ref not found"}},
		{"a variable for an action", workflow, checkout, "env:\n          NODE_OPTIONS: --require=./other.js\n        " + checkout, []string{"want none"}},
		{"another condition on the job", workflow, "name: Integration (${{ matrix.part }})\n    if: github.event_name", "name: Integration\n    if: matrix.part != 'rest' && github.event_name",
			[]string{"the integration job's if is"}},
		{"a job that may fail", workflow, matrix, matrix + "\n    continue-on-error: true", []string{"field continue-on-error not found"}},
		{"a step that may fail", workflow, "        env:\n          " + partEnv, "        continue-on-error: true\n        env:\n          " + partEnv,
			[]string{"field continue-on-error not found"}},
		{"a step with a condition", workflow, "        env:\n          " + partEnv, "        if: matrix.part != 'rest'\n        env:\n          " + partEnv,
			[]string{"field if not found"}},
		{"another variable in the step", workflow, partEnv, partEnv + "\n          GOFLAGS: -run=TestDiff", []string{"want only PART"}},
		{"another variable in the workflow", workflow, "\njobs:\n", "\nenv:\n  GOFLAGS: -run=TestDiff\njobs:\n", []string{`what "env" does`}},
		{"no time limit", workflow, runLine, `scripts/integration.sh "$PART"`, []string{"the integration job runs"}},
		{"a filter in the workflow", workflow, runLine, runLine + " -run TestDiff", []string{"the integration job runs"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newMadeUp(t)
			if tc.file != "" {
				m.change(tc.file, tc.old, tc.new)
			}
			problems := checkParts(t, m.dir)
			if tc.want == nil && problems != nil {
				t.Errorf("problems in a module that has none: %q", problems)
			}
			for _, want := range tc.want {
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, want) }) {
					t.Errorf("no problem says %q, only %q", want, problems)
				}
			}
		})
	}
}

// TestAPartThatRunsNothingFails runs the script itself on the made-up module.
func TestAPartThatRunsNothingFails(t *testing.T) {
	const ranNothing = "ran no tests"
	for _, tc := range []struct {
		name   string
		part   string
		change func(*madeUp)
		status int
		want   []string
	}{
		{"every kind of test", "rest", nil, 0,
			[]string{"--- PASS: TestAdded (", "--- PASS: TestAdded/sub (", "--- PASS: FuzzAdded (", "--- PASS: Example_runs (", "ok  \t" + module + "/internal/added\t"}},
		{"a pattern that matches nothing", "cli-1", func(m *madeUp) {
			m.write("cmd/tailsuite/named_test.go", testFile("TestRenamed"))
		}, 1, []string{ranNothing}},
		{"a package with no test files", "headscale-2", func(m *madeUp) {
			m.write("internal/engine/headscale/named_test.go", "//go:build other\n\n"+testFile("TestNamed"))
			m.write("internal/engine/headscale/other_test.go", "//go:build other\n\n"+testFile("TestOther"))
			m.write("internal/engine/headscale/lab.go", "package p\n")
		}, 1, []string{ranNothing}},
		{"a failing test", "headscale-2", func(m *madeUp) {
			m.write("internal/engine/headscale/other_test.go", "package p\n\nimport \"testing\"\n\nfunc TestOther(t *testing.T) { t.Fatal(\"broken\") }\n")
		}, 1, []string{"--- FAIL: TestOther", "FAIL\t" + module}},
		{"a failing package beside one that passes", "rest", func(m *madeUp) {
			m.write("internal/failing/failing_test.go", "package failing\n\nimport \"testing\"\n\nfunc TestFailing(t *testing.T) { t.Fatal(\"broken\") }\n")
		}, 1, []string{"--- FAIL: TestFailing", "FAIL\t" + module + "/internal/failing\t", "ok  \t" + module + "/internal/added\t"}},
		{"a package that go list can't read", "rest", func(m *madeUp) {
			m.write("internal/broken/broken.go", "not Go\n")
		}, 1, []string{"broken.go"}},
		{"a part nobody has", "headscael", nil, 2, []string{"no part is named 'headscael'"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newMadeUp(t)
			if tc.change != nil {
				tc.change(m)
			}
			out, status := runScript(t, m.dir, tc.part, "-timeout", "1m")
			if status != tc.status {
				t.Errorf("exit status %d, want %d", status, tc.status)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("the output doesn't say %q", want)
				}
			}
			if t.Failed() {
				t.Log(out)
			}
		})
	}
}
