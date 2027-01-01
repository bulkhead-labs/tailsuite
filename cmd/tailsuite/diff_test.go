package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// gitIn runs git on a folder, as a synthetic person with no config of their own.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.com"}, args...)...) //nolint:gosec // G204: this test's own arguments
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// committed puts a template in a folder of a new repository, changes it as
// asked, and commits it.
func committed(t *testing.T, template string, change func(dir string)) string {
	t.Helper()
	return committedIn(t, func(dir string) {
		if code, _, errOut := runCmd(t, "init", "--template", template, dir); code != 0 {
			t.Fatalf("init: exit %d: %s", code, errOut)
		}
	}, change)
}

// committedIn is committed for a project that fill writes.
func committedIn(t *testing.T, fill, change func(dir string)) string {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q", "-b", "main")
	dir := filepath.Join(repo, "net")
	fill(dir)
	if change != nil {
		change(dir)
	}
	commitAll(t, dir)
	return dir
}

func commitAll(t *testing.T, dir string) {
	t.Helper()
	gitIn(t, dir, "add", "-A", ".")
	gitIn(t, dir, "commit", "-q", "-m", "synthetic")
}

func rewrite(t *testing.T, path, old, with string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), old) != 1 {
		t.Fatalf("%s holds %q %d times, want once", path, old, strings.Count(string(b), old))
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), old, with, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// narrowed is startup's first two grants, in place of the wide-open
// template's one: 3 of its 9 paths open, and all of them provable.
func narrowed(t *testing.T, dir string) {
	rewrite(t, filepath.Join(dir, project.PolicyFile), `{"src": ["*"], "dst": ["*"], "ip": ["*"]},`,
		`{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},`)
}

// laptopToDB is the issue's change: one more grant.
func laptopToDB(t *testing.T, dir string) {
	rewrite(t, filepath.Join(dir, project.PolicyFile), "\t\"grants\": [\n",
		"\t\"grants\": [\n\t\t{\"src\": [\"alice@example.com\"], \"dst\": [\"tag:db\"], \"ip\": [\"tcp:5432\"]},\n")
}

// fakeLabs stands in for both labs. It shows what the command does with their
// answers, never what a lab would answer: TestDiff does, on real ones.
type fakeLabs struct {
	t *testing.T
	// open are the paths each version's lab finds open, "laptop>db:5432", or
	// "laptop>db:5432/udp"; the rest are closed.
	open map[string][]string
	// in are the logins each version's lab accepts, "laptop>server root"; the rest are
	// refused at the SSH rule.
	in map[string][]string
	// before, if set, runs in place of a version's lab until it returns nil.
	before func(ctx context.Context, side string) error
	ran    []diffVersion
	sides  []string
	copies []string
}

// anyRange is a computer that can hold every LAN.
func anyRange(context.Context, ...engine.LabPlan) error { return nil }

func (f *fakeLabs) lab(ctx context.Context, v diffVersion, _ io.Writer) (*runner.Run, error) {
	side := "now"
	if strings.HasPrefix(v.name, "the base, ") {
		side = "base"
		f.copies = append(f.copies, v.dir)
	}
	f.ran, f.sides = append(f.ran, v), append(f.sides, side)
	if f.before != nil {
		if err := f.before(ctx, side); err != nil {
			return nil, err
		}
	}
	m := &runner.Matrix{Summary: &runner.MatrixSummary{}, Skipped: v.matrix.Skipped}
	for _, c := range v.matrix.Cells {
		state, path := runner.CellClosed, fmt.Sprintf("%s>%s:%d", c.From, c.To, c.Port)
		if c.Protocol != "tcp" {
			path += "/" + c.Protocol
		}
		if slices.Contains(f.open[side], path) {
			state = runner.CellOpen
		}
		m.Cells = append(m.Cells, runner.CellResult{From: c.From, To: c.To, Protocol: c.Protocol, Port: c.Port, Probe: c.Probe, State: state})
	}
	run := &runner.Run{Engine: v.engine.Name(), Version: v.engine.Version(), Profile: v.options.Profile, Matrix: m}
	if p := v.logins; p != nil {
		run.Logins = &runner.Logins{Accounts: p.Accounts, Ordinary: p.Ordinary, NoServer: p.NoServer}
		for _, c := range p.Cells {
			l := runner.LoginResult{From: c.From, To: c.To, Login: c.As, State: runner.LoginAccepted}
			if !slices.Contains(f.in[side], c.From+">"+c.To+" "+c.As) {
				l.State, l.StoppedAt = runner.LoginDenied, "ssh"
			}
			run.Logins.Cells = append(run.Logins.Cells, l)
		}
	}
	return run, nil
}

// diff runs the command, and checks that the base's copy is gone after it.
func (f *fakeLabs) diff(ctx context.Context, dir string, args ...string) (int, string, string) {
	f.t.Helper()
	tmp := f.t.TempDir()
	f.t.Setenv("TMPDIR", tmp)
	var out, errOut bytes.Buffer
	code := diffWith(ctx, append([]string{"--dir", dir}, args...), &out, &errOut, anyRange, f.lab)
	if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
		f.t.Errorf("diff %q left %v in the temporary folder (%v)", args, left, err)
	}
	if strings.Contains(out.String()+errOut.String(), tmp) {
		f.t.Errorf("diff %q names the copy, which is gone:\n%s%s", args, out.String(), errOut.String())
	}
	return code, out.String(), errOut.String()
}

var threeOpen = []string{"laptop>server:80", "bobs-laptop>server:80", "server>db:5432"}

// The result is what the labs say of the two versions, never what the files
// say: here the files are the same, and then they say the opposite.
func TestDiffFollowsTheLabs(t *testing.T) {
	dir := committed(t, "wide-open", func(dir string) { narrowed(t, dir) })
	f := &fakeLabs{t: t, open: map[string][]string{"base": threeOpen, "now": append([]string{"laptop>db:5432"}, threeOpen...)}}
	const want = "1 path opens, 0 close, 8 unchanged\n  OPENS   laptop -> db on TCP 5432 (admin port: Postgres)\n"
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD")
	if code != 0 || out != want {
		t.Errorf("the same files: exit %d\n%s\n%s", code, out, errOut)
	}
	if !slices.Equal(f.sides, []string{"base", "now"}) {
		t.Errorf("the labs ran were %q, want the base's and then this version's", f.sides)
	}
	page := filepath.Join(t.TempDir(), "page.md")
	if code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--markdown", page); code != 0 || out != want {
		t.Errorf("--markdown: exit %d\n%s\n%s", code, out, errOut)
	}
	if b, err := os.ReadFile(page); err != nil || !strings.HasPrefix(string(b), "## tailsuite: this change opens 1 path\n") || !strings.Contains(string(b), "OPENS   laptop -&gt; db on TCP 5432") {
		t.Errorf("--markdown wrote %q, %v", b, err)
	}
	if code, out, _ := f.diff(t.Context(), dir, "--base", "HEAD", "--markdown", filepath.Join(page, "no")); code != exitCouldNotRun || out != "" {
		t.Errorf("an unwritable --markdown: exit %d, %q", code, out)
	}
	f.sides, f.ran = f.sides[:2], f.ran[:2]
	if !strings.Contains(errOut, "Comparing this version with HEAD (") {
		t.Errorf("stderr doesn't say what's compared: %s", errOut)
	}

	laptopToDB(t, dir) // the file opens it, and the labs say it closed
	f.open["base"], f.open["now"] = f.open["now"], f.open["base"]
	if code, out, _ := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || !strings.HasPrefix(out, "None of the 9 paths checked opens, 1 closes, 8 unchanged\n  CLOSES  laptop -> db") {
		t.Errorf("against the files: exit %d\n%s", code, out)
	}

	// Each lab is given its own version's files.
	base, now := f.ran[2], f.ran[3]
	if b, n := len(base.loaded.Tailnet.Policy.Policy.Grants), len(now.loaded.Tailnet.Policy.Policy.Grants); b != 2 || n != 3 {
		t.Errorf("the base has %d grants and this version %d, want 2 and 3", b, n)
	}
	if base.dir == now.dir || now.dir != dir || base.owner != dir || now.owner != dir {
		t.Errorf("the base is in %s for %s, and this version in %s for %s", base.dir, base.owner, now.dir, now.owner)
	}
	if _, err := os.Stat(filepath.Join(dir, stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("diff wrote in the project's %s: %v", stateDir, err)
	}
}

// A grant on a port that lab.yaml doesn't declare opens a path nobody checks.
// The answer must not say that no path opens.
func TestDiffClaimsOnlyWhatWasChecked(t *testing.T) {
	dir := committed(t, "wide-open", func(dir string) { narrowed(t, dir) })
	rewrite(t, filepath.Join(dir, project.PolicyFile), "\t\"grants\": [\n",
		"\t\"grants\": [\n\t\t{\"src\": [\"alice@example.com\"], \"dst\": [\"tag:db\"], \"ip\": [\"tcp:22\"]},\n")
	f := &fakeLabs{t: t, open: map[string][]string{"base": threeOpen, "now": threeOpen}}
	const want = "None of the 9 paths checked opens, 0 close, 9 unchanged"
	if code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || out != want+"\n" {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 || d.Title != want || len(d.Paths) != 9 {
		t.Errorf("exit %d, %v, %q\n%s", code, err, d.Title, errOut)
	}
	for _, v := range f.ran {
		for _, c := range v.matrix.Cells {
			if c.Port == 22 {
				t.Errorf("%s checks port 22, which lab.yaml doesn't declare", v.name)
			}
		}
	}

	// Declared in this version alone, it's apart, and doesn't open either.
	rewrite(t, filepath.Join(dir, project.LabFile), "listen: [{ tcp: 5432 }]", "listen: [{ tcp: 5432 }, { tcp: 22 }]")
	f.open["now"] = append([]string{"laptop>db:22"}, threeOpen...)
	const apart = "None of the 9 paths checked in both versions opens, 0 close, 9 unchanged. 3 more are declared only in this version (1 open)\n"
	if code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || !strings.HasPrefix(out, apart) || !strings.Contains(out, "  open    laptop -> db on TCP 22 (admin port: SSH)\n") {
		t.Errorf("declared: exit %d\n%s\n%s", code, out, errOut)
	}
}

// One port over TCP and over UDP is two paths, in lab.yaml and in the answer.
// A UDP listener that only this version has makes paths that nobody checked
// in the base, and an open one of those doesn't open.
func TestDiffTellsUDPFromTCP(t *testing.T) {
	dir := committed(t, "wide-open", func(dir string) {
		narrowed(t, dir)
		rewrite(t, filepath.Join(dir, project.LabFile), "listen: [{ tcp: 5432 }]", "listen: [{ tcp: 5432 }, { udp: 5432 }]")
	})
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"ip": ["tcp:5432"]`, `"ip": ["udp:5432"]`)
	web := threeOpen[:2]
	f := &fakeLabs{t: t, open: map[string][]string{"base": threeOpen, "now": append([]string{"server>db:5432/udp"}, web...)}}
	const want = `1 path opens, 1 closes, 10 unchanged
  OPENS   server -> db on UDP 5432
  CLOSES  server -> db on TCP 5432 (admin port: Postgres)
`
	if code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || out != want {
		t.Errorf("from TCP to UDP: exit %d\n%s\n%s", code, out, errOut)
	}

	rewrite(t, filepath.Join(dir, project.LabFile), "listen: [{ http: 80 }, { tcp: 9000 }]", "listen: [{ http: 80 }, { udp: 80 }, { tcp: 9000 }]")
	f.open["now"] = append(f.open["now"], "laptop>server:80/udp")
	const apart = `1 path opens, 1 closes, 10 unchanged. 3 more are declared only in this version (1 open)
  OPENS   server -> db on UDP 5432
  CLOSES  server -> db on TCP 5432 (admin port: Postgres)

Declared only in this version, so there's nothing to compare with (new port: server UDP 80):
  open    laptop -> server on UDP 80
  closed  bobs-laptop -> server on UDP 80
  closed  db -> server on UDP 80
`
	if code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || out != apart {
		t.Errorf("a new UDP listener: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestDiffJSONOutput(t *testing.T) {
	dir := committed(t, "wide-open", nil)
	f := &fakeLabs{t: t, open: map[string][]string{"base": threeOpen, "now": threeOpen}}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "main", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 {
		t.Fatalf("exit %d, %v\n%s\n%s", code, err, out, errOut)
	}
	if want := (runner.DiffBase{Ref: "main", Commit: gitIn(t, dir, "rev-parse", "HEAD")}); d.Base != want {
		t.Errorf("base %+v, want %+v", d.Base, want)
	}
	if d.Engine != "headscale" || d.Version == "" || d.Profile != "default" || d.Summary != (runner.DiffSummary{Unchanged: 9}) || len(d.Paths) != 9 || d.Warnings == nil || len(d.Warnings) != 0 {
		t.Errorf("%+v", d)
	}
}

// Whatever changed, and whatever the profile says of unproven tests, the exit
// is 0, and every path is compared.
func TestDiffExitsZero(t *testing.T) {
	dir := committed(t, "startup", func(dir string) {
		rewrite(t, filepath.Join(dir, project.LabFile), "  pr: { engine: headscale, skip: [slow] }\n",
			"  pr: { engine: headscale, skip: [slow], only: [no-such-label], unproven: fail }\n")
	})
	all := []string{"laptop>server:80", "bobs-laptop>server:80", "db>server:80", "laptop>server:9000", "bobs-laptop>server:9000", "db>server:9000", "laptop>db:5432", "bobs-laptop>db:5432", "server>db:5432"}
	for name, c := range map[string]struct {
		base, now []string
		want      string
	}{
		"opens":   {nil, all, "9 paths newly open, 0 close, 0 unchanged\n"},
		"closes":  {all, nil, "None of the 9 paths checked opens, 9 close, 0 unchanged\n"},
		"nothing": {all, all, "None of the 9 paths checked opens, 0 close, 9 unchanged\n"},
	} {
		for _, args := range [][]string{nil, {"--profile", "pr"}} {
			f := &fakeLabs{t: t, open: map[string][]string{"base": c.base, "now": c.now}}
			code, out, errOut := f.diff(t.Context(), dir, append([]string{"--base", "HEAD"}, args...)...)
			if code != 0 || !strings.HasPrefix(out, c.want) {
				t.Errorf("%s, %q: exit %d\n%s\n%s", name, args, code, out, errOut)
			}
		}
	}

	// Nothing can be compared: the base's tofu/ applies more than tailsuite's
	// module, so no lab stands in for it, and none is started.
	extra := filepath.Join(dir, "tofu", "extra.tf")
	if err := os.WriteFile(extra, []byte(`resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitAll(t, dir)
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	f := &fakeLabs{t: t, open: map[string][]string{"now": all}}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD")
	if code != 0 || !strings.HasPrefix(out, "None of the 9 declared paths could be compared\n") || !strings.Contains(out, "base: REFUSED: ") || !strings.Contains(out, "resource block") || strings.Contains(out, "OPENS") {
		t.Errorf("a refused base: exit %d\n%s\n%s", code, out, errOut)
	}
	if !slices.Equal(f.sides, []string{"now"}) {
		t.Errorf("a refused base: ran the labs of %q", f.sides)
	}

	// With no tofu/ at all, the reason names the folder as git does.
	gitIn(t, dir, "rm", "-r", "-q", "--cached", "tofu")
	rewrite(t, filepath.Join(dir, project.LabFile), "  server:\n", "  server:\n    user: alice@example.com\n")
	rewrite(t, filepath.Join(dir, project.LabFile), "  db:\n", "  db:\n    user: alice@example.com\n")
	gitIn(t, dir, "add", project.LabFile)
	gitIn(t, dir, "commit", "-q", "-m", "synthetic")
	if code, out, _ := f.diff(t.Context(), dir, "--base", "HEAD"); code != 0 || !strings.Contains(out, "HEAD:net/tofu") || !strings.Contains(out, "tailsuite upgrade tofu makes it") || !strings.Contains(out, "This is the base's tofu/, so don't run that for it here") {
		t.Errorf("no tofu/ in the base: exit %d\n%s", code, out)
	}
}

// Both versions run on the engine the project asks for now, whatever the
// base's own profile says.
func TestDiffUsesOneEngine(t *testing.T) {
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	dir := committed(t, "wide-open", func(dir string) {
		rewrite(t, filepath.Join(dir, project.LabFile), "  default: { engine: headscale }\n", "  default: { engine: tailscale }\n")
	})
	rewrite(t, filepath.Join(dir, project.LabFile), "  default: { engine: tailscale }\n", "  default: { engine: headscale }\n  mine: { engine: headscale }\n")
	f := &fakeLabs{t: t}
	for _, args := range [][]string{nil, {"--profile", "mine"}} { // the base has no profile "mine"
		f.ran = nil
		if code, _, errOut := f.diff(t.Context(), dir, append([]string{"--base", "HEAD"}, args...)...); code != 0 {
			t.Fatalf("%q: exit %d\n%s", args, code, errOut)
		}
		for _, v := range f.ran {
			if v.engine.Name() != "headscale" || v.options.Engine != "headscale" {
				t.Errorf("%q: %s ran on %s", args, v.name, v.engine.Name())
			}
		}
	}

	// On Tailscale, missing credentials stop it before any lab.
	f.sides = nil
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--engine", "tailscale")
	if code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "TAILSCALE_OAUTH_CLIENT_ID") || len(f.sides) != 0 {
		t.Errorf("without credentials: exit %d, labs %q\n%s%s", code, f.sides, out, errOut)
	}
}

// Everything that can be wrong with the files or the ref is found before
// any lab starts, and exits 3.
func TestDiffCouldNotRun(t *testing.T) {
	good := committed(t, "wide-open", nil)
	broken := committed(t, "wide-open", func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, project.LabFile), []byte("version: 1\nnonsense: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	for name, c := range map[string]struct {
		dir  string
		args []string
		want []string
	}{
		"no base":              {good, nil, []string{"--base", "origin/main"}},
		"no such ref":          {good, []string{"--base", "origin/main"}, []string{`"origin/main" names no commit`, "git fetch"}},
		"a ref like an option": {good, []string{"--base=--help"}, []string{"starts with a hyphen"}},
		"no such engine":       {good, []string{"--base", "HEAD", "--engine", "netbird"}, []string{`no engine "netbird"`}},
		"no such profile":      {good, []string{"--base", "HEAD", "--profile", "nope"}, []string{`no profile "nope"`}},
		"an argument":          {good, []string{"--base", "HEAD", "extra"}, []string{"unexpected argument"}},
		"a test's flag":        {good, []string{"--base", "HEAD", "--only", "slow"}, []string{"flag provided but not defined"}},
		"not a project":        {filepath.Dir(good), []string{"--base", "HEAD"}, []string{"no tailsuite project"}},
		"a broken file now":    {broken, []string{"--base", "HEAD"}, []string{"this version: ", "nonsense"}},
	} {
		f := &fakeLabs{t: t}
		code, out, errOut := f.diff(t.Context(), c.dir, c.args...)
		if code != exitCouldNotRun || out != "" || len(f.sides) != 0 {
			t.Errorf("%s: exit %d, labs %q\n%s", name, code, f.sides, out)
		}
		for _, want := range c.want {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: stderr %q, want %q", name, errOut, want)
			}
		}
	}

	// The base's own files, and tags it never had.
	lab, err := os.ReadFile(filepath.Join(good, project.LabFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, project.LabFile), lab, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeLabs{t: t}
	if code, _, errOut := f.diff(t.Context(), broken, "--base", "HEAD"); code != exitCouldNotRun || !strings.Contains(errOut, "the base, HEAD (") || !strings.Contains(errOut, "nonsense") || len(f.sides) != 0 {
		t.Errorf("a broken base: exit %d, labs %q\n%s", code, f.sides, errOut)
	}
	gitIn(t, good, "rm", "-q", "--cached", project.TFVarsFile)
	gitIn(t, good, "commit", "-q", "-m", "synthetic")
	if code, _, errOut := f.diff(t.Context(), good, "--base", "HEAD"); code != exitCouldNotRun || !strings.Contains(errOut, "warning: "+project.TFVarsFile+" isn't in HEAD (") || !strings.Contains(errOut, "neither a user nor tags") || len(f.sides) != 0 {
		t.Errorf("a base without its tags: exit %d, labs %q\n%s", code, f.sides, errOut)
	}
}

// However a run ends, the copy is gone (diff checks that), nothing is
// printed as a result, and no lab starts after a failed one.
func TestDiffStops(t *testing.T) {
	dir := committed(t, "wide-open", nil)
	for _, side := range []string{"base", "now"} {
		want := map[string][]string{"base": {"base"}, "now": {"base", "now"}}[side]
		f := &fakeLabs{t: t}
		f.before = func(_ context.Context, s string) error {
			if s == side {
				return errors.New("the lab didn't start: in " + f.copies[0] + "/tofu")
			}
			return nil
		}
		code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD")
		if code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "the lab didn't start: in HEAD:net/tofu") || !slices.Equal(f.sides, want) {
			t.Errorf("the %s lab fails: exit %d, labs %q\n%s%s", side, code, f.sides, out, errOut)
		}

		// Interrupted, whether or not the lab step notices.
		for _, notices := range []bool{true, false} {
			ctx, cancel := context.WithCancel(t.Context())
			f = &fakeLabs{t: t, before: func(ctx context.Context, s string) error {
				if s != side {
					return nil
				}
				cancel()
				if notices {
					return ctx.Err()
				}
				return nil
			}}
			code, out, errOut = f.diff(ctx, dir, "--base", "HEAD")
			cancel()
			if code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "interrupted") || !slices.Equal(f.sides, want) {
				t.Errorf("interrupted on the %s lab: exit %d, labs %q\n%s%s", side, code, f.sides, out, errOut)
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &fakeLabs{t: t}
	if code, out, errOut := f.diff(ctx, dir, "--base", "HEAD"); code != exitCouldNotRun || out != "" || !strings.Contains(errOut, "interrupted") || len(f.sides) != 0 {
		t.Errorf("interrupted before any lab: exit %d, labs %q\n%s", code, f.sides, errOut)
	}
}

// withSSH gives the db Tailscale's SSH server, and the policy these ssh rules.
func withSSH(t *testing.T, dir, rules string) {
	t.Helper()
	rewrite(t, filepath.Join(dir, project.LabFile), "  db:\n", "  db:\n    ssh: true\n")
	rewrite(t, filepath.Join(dir, project.PolicyFile), "\t\"grants\": [\n", "\t\"ssh\": ["+rules+"],\n\t\"grants\": [\n")
}

const aliceAs = `{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:db"], "users": ["%s"]}`

// Who may log in is compared apart from who reaches port 22, and both versions are
// tried as the same accounts: those that either policy names, and this version's
// tests/. An account that only the new policy names opens, and isn't a login that
// only this version has.
func TestDiffComparesLogins(t *testing.T) {
	dir := committed(t, "wide-open", func(dir string) { withSSH(t, dir, fmt.Sprintf(aliceAs, "deploy")) })
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"users": ["deploy"]`, `"users": ["admin"]`)
	if err := os.WriteFile(filepath.Join(dir, "tests", "logins.yaml"), []byte("version: 1\ntests:\n  - { name: no oncall, from: laptop, to: db, ssh: oncall, expect: deny }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeLabs{t: t, in: map[string][]string{"base": {"laptop>db deploy"}, "now": {"laptop>db admin"}}}
	const want = `None of the 12 paths checked opens, 0 close, 12 unchanged

1 SSH login opens, 1 closes, 13 unchanged
  OPENS   laptop -> db as admin
  CLOSES  laptop -> db as deploy
The accounts of these logins: root, tailsuite-user (the name tailsuite gives to an ordinary account), admin, deploy, oncall.
They're the lab's own, so this says what the policy did, not that your server has the account.
`
	page := filepath.Join(t.TempDir(), "page.md")
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--markdown", page)
	if code != 0 || out != want || strings.Contains(errOut, "warning") {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
	if b, err := os.ReadFile(page); err != nil || !strings.HasPrefix(string(b), "## tailsuite: this change opens 1 SSH login\n") {
		t.Errorf("the page is %q, %v", b, err)
	}
	for _, v := range f.ran {
		if got := v.logins.Accounts; !slices.Equal(got, []string{"root", suite.OrdinaryAccount, "admin", "deploy", "oncall"}) {
			t.Errorf("%s is tried as %q", v.name, got)
		}
	}

	// A diff runs no test, so one that can't be read stops nothing. It says what that
	// costs, and only where there are logins to try.
	const says = "tests/ couldn't be read, so no SSH login is tried as an account that only tests/ names: "
	if err := os.WriteFile(filepath.Join(dir, "tests", "broken.yaml"), []byte("nonsense: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = f.diff(t.Context(), dir, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 || len(d.Warnings) != 1 || !strings.HasPrefix(d.Warnings[0], says) || strings.Count(errOut, "tailsuite: warning: "+says) != 1 {
		t.Errorf("a broken tests/: exit %d, %v, warns %q\n%s", code, err, d.Warnings, errOut)
	}
	if d.Logins == nil || !slices.Equal(d.Logins.Accounts, []string{"root", suite.OrdinaryAccount, "admin", "deploy"}) || d.Logins.Summary.Opens != 1 {
		t.Errorf("a broken tests/: %+v", d.Logins)
	}
	plain := committed(t, "wide-open", func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "tests", "broken.yaml"), []byte("nonsense: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if code, out, errOut := f.diff(t.Context(), plain, "--base", "HEAD"); code != 0 || strings.Contains(out+errOut, "login") || strings.Contains(errOut, "warning") {
		t.Errorf("a broken tests/ and no SSH server: exit %d\n%s\n%s", code, out, errOut)
	}
}

// An ssh rule with no server to try it on is never read as no change, and a version
// that no lab can stand in for has no login that compares.
func TestDiffLoginsThatCantBeTried(t *testing.T) {
	dir := committed(t, "wide-open", func(dir string) { withSSH(t, dir, fmt.Sprintf(aliceAs, "root")) })
	extra := filepath.Join(dir, "tofu", "extra.tf")
	if err := os.WriteFile(extra, []byte(`resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeLabs{t: t, in: map[string][]string{"base": {"laptop>db root"}}}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD")
	if code != 0 || !strings.Contains(out, "\nNone of the 6 SSH logins could be compared\n") || !strings.Contains(out, "          base: accepted\n          now:  REFUSED: ") || strings.Contains(out, "CLOSES") || !slices.Equal(f.sides, []string{"base"}) {
		t.Errorf("no lab for this version: exit %d, labs %q\n%s\n%s", code, f.sides, out, errOut)
	}

	rules := committed(t, "wide-open", func(dir string) {
		withSSH(t, dir, fmt.Sprintf(aliceAs, "deploy"))
		rewrite(t, filepath.Join(dir, project.LabFile), "    ssh: true\n", "")
	})
	rewrite(t, filepath.Join(rules, project.PolicyFile), `"users": ["deploy"]`, `"users": ["root"]`)
	const says = "None of the 9 paths checked opens, 0 close, 9 unchanged\n\nSSH logins weren't compared: no device has ssh: true in either version's lab.yaml, so a change to the policy's ssh rules isn't seen here\n"
	if code, out, errOut := f.diff(t.Context(), rules, "--base", "HEAD"); code != 0 || out != says {
		t.Errorf("no server: exit %d\n%s\n%s", code, out, errOut)
	}

	// The base's logins were tried. This version takes the server away and lets root in.
	gone := committed(t, "wide-open", func(dir string) { withSSH(t, dir, fmt.Sprintf(aliceAs, "deploy")) })
	rewrite(t, filepath.Join(gone, project.LabFile), "    ssh: true\n", "")
	rewrite(t, filepath.Join(gone, project.PolicyFile), `"users": ["deploy"]`, `"users": ["root"]`)
	f = &fakeLabs{t: t, in: map[string][]string{"base": {"laptop>db deploy"}}}
	const untried = "\nNo SSH login is in both versions. 9 were only in the base (1 accepted). This version's ssh rules weren't tried: no device has ssh: true in its lab.yaml\n"
	if code, out, errOut := f.diff(t.Context(), gone, "--base", "HEAD"); code != 0 || !strings.Contains(out, untried) {
		t.Errorf("the server is gone: exit %d\n%s\n%s", code, out, errOut)
	}
}

// A lab that didn't check its paths makes no diff, and what a lab warns of
// says which one.
func TestDiffPassesOnWhatALabSays(t *testing.T) {
	dir := committed(t, "wide-open", nil)
	f := &fakeLabs{t: t}
	skipping := func(ctx context.Context, v diffVersion, stderr io.Writer) (*runner.Run, error) {
		v.matrix = &suite.Matrix{Skipped: "--run x"}
		return f.lab(ctx, v, stderr)
	}
	var out, errOut bytes.Buffer
	if code := diffWith(t.Context(), []string{"--dir", dir, "--base", "HEAD"}, &out, &errOut, anyRange, skipping); code != exitCouldNotRun || out.Len() != 0 || !strings.Contains(errOut.String(), "the base's paths weren't checked (--run x)") {
		t.Errorf("a skipped matrix: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	warning := func(ctx context.Context, v diffVersion, stderr io.Writer) (*runner.Run, error) {
		r, err := f.lab(ctx, v, stderr)
		r.Warnings = []string{"synthetic"}
		return r, err
	}
	out.Reset()
	errOut.Reset()
	if code := diffWith(t.Context(), []string{"--dir", dir, "--base", "HEAD"}, &out, &errOut, anyRange, warning); code != 0 || out.String() != "None of the 9 paths checked opens, 0 close, 9 unchanged\n" ||
		strings.Count(errOut.String(), "warning: the base, HEAD (") != 1 || strings.Count(errOut.String(), "warning: this version: synthetic\n") != 1 {
		t.Errorf("warnings: exit %d\n%s%s", code, out.String(), errOut.String())
	}

	// What the base's lab warned of is said even if the second lab fails.
	failing := func(ctx context.Context, v diffVersion, stderr io.Writer) (*runner.Run, error) {
		if v.name == "this version" {
			return nil, errors.New("the lab didn't start")
		}
		return warning(ctx, v, stderr)
	}
	out.Reset()
	errOut.Reset()
	if code := diffWith(t.Context(), []string{"--dir", dir, "--base", "HEAD"}, &out, &errOut, anyRange, failing); code != exitCouldNotRun || out.Len() != 0 || strings.Count(errOut.String(), "warning: the base, HEAD (") != 1 {
		t.Errorf("a warning, then a failure: exit %d\n%s%s", code, out.String(), errOut.String())
	}
}
