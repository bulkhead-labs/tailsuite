package gitbase

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// repo is a real git repository, with no config but its own.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	// The copies go here, so a test can see that none is left.
	t.Setenv("TMPDIR", t.TempDir())
	// The user's own config, with its hooks and filters, has no part in it.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, name := range located {
		t.Setenv(name, "") // so that it's put back after
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &repo{t: t, dir: dir}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *repo) git(args ...string) string { r.t.Helper(); return r.gitIn("", args...) }

func (r *repo) gitIn(stdin string, args ...string) string {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "git", append([]string{"-C", r.dir, "-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.com", "-c", "protocol.file.allow=always"}, args...)...) //nolint:gosec // G204: this test's own arguments
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) link(target, name string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit() string {
	r.t.Helper()
	r.git("add", "-A", "-f")
	r.git("commit", "-q", "--allow-empty", "-m", "synthetic")
	return r.git("rev-parse", "HEAD")
}

// project writes a project's files into a folder of the repository. What's in
// them says which version they are.
func (r *repo) project(folder, version string) {
	for _, name := range []string{"policy.hujson", "lab.yaml", "tofu/tailsuite.tf", "tofu/tailnet.auto.tfvars", "tests/one.yaml"} {
		r.write(filepath.Join(folder, name), version+" "+name)
	}
}

func (r *repo) read(folder, ref string) (*Base, error) {
	r.t.Helper()
	b, err := Read(r.t.Context(), filepath.Join(r.dir, folder), ref)
	if err == nil {
		r.t.Cleanup(func() { _ = b.Close() })
	}
	return b, err
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := os.DirFS(dir)
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s isn't a plain file", p)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Mode().Perm() != 0o600 {
			return fmt.Errorf("%s has mode %v, want 0600", p, fi.Mode())
		}
		b, err := fs.ReadFile(root, p)
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// copied are the files a lab needs. tests/ isn't one: no test runs.
func copied(version string) map[string]string {
	out := map[string]string{}
	for _, name := range []string{"policy.hujson", "lab.yaml", "tofu/tailsuite.tf", "tofu/tailnet.auto.tfvars"} {
		out[name] = version + " " + name
	}
	return out
}

func (r *repo) wantCopy(b *Base, err error, want map[string]string) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
	if got := tree(r.t, b.Dir); !maps.Equal(got, want) {
		r.t.Errorf("the copy holds %q, want %q", got, want)
	}
}

// noneLeft checks that a failed read left no folder behind.
func (r *repo) noneLeft(what string) {
	r.t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "tailsuite-base-*"))
	if err != nil || len(left) != 0 {
		r.t.Errorf("%s: left %q (%v)", what, left, err)
	}
}

// Every way a base is named gives the commit's files, whatever the folder
// holds now.
func TestReadsTheCommit(t *testing.T) {
	r := newRepo(t)
	r.project("net", "old")
	first := r.commit()
	r.git("tag", "-a", "-m", "synthetic", "v1")
	r.project("net", "new")
	r.commit()
	r.git("update-ref", "refs/remotes/origin/main", first)
	r.project("net", "uncommitted")

	for _, ref := range []string{first, first[:10], "HEAD~1", "v1", "origin/main", "refs/tags/v1", "HEAD^"} {
		b, err := r.read("net", ref)
		r.wantCopy(b, err, copied("old"))
		if b.Commit != first || b.Ref != ref || b.Folder != "net" || len(b.Warnings) != 0 {
			t.Errorf("%s: %+v, want the commit %s and no warning", ref, b, first)
		}
		if got, want := b.Path("tofu", "x.tf"), ref+":net/tofu/x.tf"; got != want {
			t.Errorf("Path %q, want %q", got, want)
		}
		if err := b.Close(); err != nil {
			t.Error(err)
		}
		r.noneLeft(ref)
	}
	b, err := r.read("net", "HEAD")
	r.wantCopy(b, err, copied("new"))
	if fi, err := os.Stat(b.Dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the copy's folder has mode %v (%v), want 0700", fi.Mode(), err)
	}
}

// Where the project is in the repository doesn't matter.
func TestFindsTheProjectsFolder(t *testing.T) {
	r := newRepo(t)
	r.project(".", "top")
	r.project("a dir/ünï", "deep")
	r.link("a dir/ünï", "linked")
	r.commit()
	for folder, want := range map[string][2]string{
		".": {"top", "."}, "a dir/ünï": {"deep", "a dir/ünï"}, "linked": {"deep", "a dir/ünï"},
	} {
		b, err := r.read(folder, "HEAD")
		r.wantCopy(b, err, copied(want[0]))
		if b.Folder != want[1] {
			t.Errorf("%s: folder %q, want %q", folder, b.Folder, want[1])
		}
	}

	// A project inside a submodule is read from the submodule's own commits.
	sub := &repo{t: t, dir: filepath.Join(t.TempDir(), "sub")}
	if err := os.Mkdir(sub.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sub.git("init", "-q", "-b", "main")
	sub.project("net", "in the submodule")
	id := sub.commit()
	r.git("submodule", "--quiet", "add", sub.dir, "mod")
	b, err := r.read("mod/net", "HEAD")
	r.wantCopy(b, err, copied("in the submodule"))
	if b.Commit != id {
		t.Errorf("commit %s, want the submodule's %s", b.Commit, id)
	}
}

// A symlink is followed inside the commit, never on the disk: here what it
// leads to has changed since.
func TestSymlinksInTheCommit(t *testing.T) {
	r := newRepo(t)
	r.project("net", "v1")
	for _, name := range []string{"net/policy.hujson", "net/tofu/tailsuite.tf"} {
		if err := os.Remove(filepath.Join(r.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	r.write("shared/policy.hujson", "shared policy")
	r.write("shared/tailsuite.tf", "shared module")
	r.write("shared/modules/x.tf", "not read")
	r.link("../shared/policy.hujson", "net/policy.hujson")
	r.link("../../shared/tailsuite.tf", "net/tofu/tailsuite.tf")
	r.link("../../shared/modules", "net/tofu/modules")
	r.commit()
	want := copied("v1")
	want["policy.hujson"], want["tofu/tailsuite.tf"] = "shared policy", "shared module"
	r.write("shared/policy.hujson", "changed since")
	b, err := r.read("net", "HEAD")
	r.wantCopy(b, err, want)

	// tofu/ itself, and a folder above the project.
	r2 := newRepo(t)
	r2.project("real", "v2")
	r2.project("other", "v2")
	if err := os.RemoveAll(filepath.Join(r2.dir, "other", "tofu")); err != nil {
		t.Fatal(err)
	}
	r2.link("../real/tofu", "other/tofu")
	r2.commit()
	b, err = r2.read("other", "HEAD")
	r2.wantCopy(b, err, copied("v2"))

	// The project's own folder, a real one here and a symlink in the commit.
	r3 := newRepo(t)
	r3.project("real", "v3")
	r3.link("real", "net")
	id := r3.commit()
	if err := os.Remove(filepath.Join(r3.dir, "net")); err != nil {
		t.Fatal(err)
	}
	r3.project("net", "v4")
	b, err = r3.read("net", id)
	r3.wantCopy(b, err, copied("v3"))
}

// What a commit can hold that can't be compared is an error that says so,
// and leaves nothing.
func TestCannotRead(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("never read"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*repo)
		want   []string
	}{
		"a symlink out of the repository": {func(r *repo) { r.link("../../../elsewhere", "net/tofu/x.tf") }, []string{"HEAD:net/tofu/x.tf", "leaves the repository"}},
		"an absolute symlink":             {func(r *repo) { r.link(outside, "net/tofu/x.tf") }, []string{"HEAD:net/tofu/x.tf", "leaves the repository"}},
		"a symlink to nothing":            {func(r *repo) { r.link("gone", "net/tofu/x.tf") }, []string{"net/tofu/x.tf", "doesn't have"}},
		"a symlink to itself":             {func(r *repo) { r.link("x.tf", "net/tofu/x.tf") }, []string{"net/tofu/x.tf", "back to itself"}},
		"a symlink through a file":        {func(r *repo) { r.link("tailsuite.tf/y", "net/tofu/x.tf") }, []string{"net/tofu/x.tf", "isn't a folder"}},
		"a folder for the policy": {func(r *repo) {
			_ = os.Remove(filepath.Join(r.dir, "net/policy.hujson"))
			r.write("net/policy.hujson/x", "")
		}, []string{"net/policy.hujson", "a folder, not a file"}},
		"a file for tofu/": {func(r *repo) {
			_ = os.RemoveAll(filepath.Join(r.dir, "net/tofu"))
			r.write("net/tofu", "")
		}, []string{"HEAD:net/tofu", "a file, not a folder"}},
		"one project file": {func(r *repo) { _ = os.Remove(filepath.Join(r.dir, "net/lab.yaml")) }, []string{"HEAD:net", "lab.yaml is missing"}},
	} {
		r := newRepo(t)
		r.project("net", "v1")
		change := c.change
		change(r)
		r.commit()
		_, err := r.read("net", "HEAD")
		if err == nil {
			t.Errorf("%s: read", name)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		}
		r.noneLeft(name)
	}

	// A submodule for tofu/, for one of its files, and for the policy.
	for _, at := range []string{"net/tofu", "net/tofu/x.tf", "net/policy.hujson"} {
		r := newRepo(t)
		r.project("net", "v1")
		id := r.commit()
		if at != "net/tofu/x.tf" {
			r.git("rm", "-q", "-r", "--cached", at)
		}
		r.git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("ab", 20)+","+at)
		r.git("commit", "-q", "-m", "synthetic")
		if _, err := r.read("net", "HEAD"); err == nil || !strings.Contains(err.Error(), at) || !strings.Contains(err.Error(), "submodule") {
			t.Errorf("a submodule at %s: %v", at, err)
		}
		r.noneLeft(at)
		if _, err := r.read("net", id); err != nil {
			t.Errorf("the commit before the submodule: %v", err)
		}
	}
	// A submodule for the project's folder, and for the one above it. The
	// Action counts on an error here (0052).
	for _, at := range []string{"nets/net", "nets"} {
		r := newRepo(t)
		r.project("nets/net", "v1")
		r.git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("ab", 20)+","+at)
		r.git("commit", "-q", "-m", "synthetic")
		if b, err := r.read("nets/net", "HEAD"); err == nil {
			t.Errorf("a submodule at %s was read as %v", at, b)
		}
		r.noneLeft(at)
	}
}

// A commit can hold names that git's own tools don't write. None may put a
// file anywhere but in the copy.
func TestHostileNames(t *testing.T) {
	for _, name := range []string{"..", ".", ".git/x", "x\n.tf", "x\x1b[31m.tf", "x\xff.tf"} {
		r := newRepo(t)
		r.project("net", "v1")
		r.commit()
		blob := r.gitIn("hostile", "hash-object", "-w", "--stdin")
		var id []byte
		for i := 0; i < len(blob); i += 2 {
			var b byte
			if _, err := fmt.Sscanf(blob[i:i+2], "%02x", &b); err != nil {
				t.Fatal(err)
			}
			id = append(id, b)
		}
		tofu := r.gitIn("100644 "+name+"\x00"+string(id), "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
		net := r.gitIn("100644 blob "+blob+"\tpolicy.hujson\n100644 blob "+blob+"\tlab.yaml\n040000 tree "+tofu+"\ttofu\n", "mktree")
		root := r.gitIn("040000 tree "+net+"\tnet\n", "mktree")
		commit := r.git("commit-tree", "-m", "synthetic", root)
		if b, err := r.read("net", commit); err == nil {
			t.Errorf("a file named %q was read: %q", name, tree(t, b.Dir))
		} else if !strings.Contains(err.Error(), "isn't a plain file name") || !printable(err.Error()) {
			t.Errorf("a file named %q: %q", name, err)
		}
		r.noneLeft(name)
	}
	for name, want := range map[string]bool{"a.tf": true, ".terraform.lock.hcl": true, "a b": true, "": false, ".": false, "..": false, "a/b": false, "/a": false, `a\b`: false, "a\x00b": false, "a\nb": false, "a\tb": false, "a\x1b[31mb": false, "a\x7fb": false, "a\u202eb": false, "a\xffb": false, "é.tf": true} {
		if plain(name) != want {
			t.Errorf("plain(%q) = %v", name, !want)
		}
	}
}

func TestNoSuchBase(t *testing.T) {
	r := newRepo(t)
	r.write("README", "synthetic")
	before := r.commit()
	r.project("net", "v1")
	r.commit()
	for ref, want := range map[string]string{
		"":                  "is empty",
		"--help":            "starts with a hyphen",
		"-x":                "starts with a hyphen",
		"a\x00b":            "can't be printed",
		"HEAD\n":            "can't be printed",
		"\x1b[31m":          "can't be printed",
		"\xff":              "can't be printed",
		"nope":              "names no commit",
		"origin/main":       "never fetches",
		"HEAD~1..HEAD":      "names no commit",
		"HEAD~1...HEAD":     "names no commit",
		"^HEAD":             "names no commit",
		"HEAD^@":            "names no commit",
		"HEAD:net":          "names no commit",
		"HEAD:net/lab.yaml": "names no commit",
		"HEAD; touch pwned": "names no commit",
		"$(touch pwned)":    "names no commit",
		before:              "(" + before[:7] + ") has no tailsuite project in net/, so there's nothing to compare with",
	} {
		if _, err := r.read("net", ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", ref, err, want)
		}
		r.noneLeft(ref)
	}
	if exists(filepath.Join(r.dir, "pwned")) || exists(filepath.Join(r.dir, "net", "pwned")) {
		t.Error("a ref ran a command")
	}

	// Not in a repository, or not in its files.
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(r.dir))
	if _, err := Read(t.Context(), t.TempDir(), "HEAD"); err == nil || !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("outside a repository: %v", err)
	}
	// Older gits read there, and find no working tree. Newer ones refuse to.
	if _, err := r.read(".git", "HEAD"); err == nil || !strings.Contains(err.Error(), "working tree") && !strings.Contains(err.Error(), "bare repository") {
		t.Errorf("in .git: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Read(ctx, filepath.Join(r.dir, "net"), "HEAD"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	r.noneLeft("cancelled")

	t.Setenv("PATH", t.TempDir())
	if _, err := r.read("net", "HEAD"); err == nil || !strings.Contains(err.Error(), "no git on PATH") {
		t.Errorf("with no git: %v", err)
	}
}

func TestWarnings(t *testing.T) {
	const lacks, tags = "lacks some of the commits", "tofu/tailnet.auto.tfvars isn't in"
	check := func(what string, b *Base, err error, want ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if len(b.Warnings) != len(want) {
			t.Fatalf("%s: warnings %q, want %q", what, b.Warnings, want)
		}
		for i, w := range want {
			if !strings.Contains(b.Warnings[i], w) {
				t.Errorf("%s: warning %q, want %q", what, b.Warnings[i], w)
			}
		}
	}
	r := newRepo(t)
	r.project("net", "v1")
	if err := os.Remove(filepath.Join(r.dir, "net/tofu/tailnet.auto.tfvars")); err != nil {
		t.Fatal(err)
	}
	first := r.commit()
	b, err := r.read("net", "HEAD")
	check("up to date", b, err)

	r.write("net/tofu/tailnet.auto.tfvars", "untracked")
	b, err = r.read("net", "HEAD")
	check("tags that aren't committed", b, err, tags)
	if exists(filepath.Join(b.Dir, "tofu", "tailnet.auto.tfvars")) {
		t.Error("the untracked file is in the base")
	}

	r.commit()
	r.git("branch", "ahead")
	r.git("reset", "-q", "--soft", first)
	b, err = r.read("net", "ahead")
	check("a base with commits this branch lacks", b, err, lacks)

	// A shallow clone can't tell. It has the base's files all the same.
	clone := &repo{t: t, dir: filepath.Join(t.TempDir(), "clone")}
	r.git("clone", "-q", "--depth", "1", "--no-single-branch", "file://"+r.dir, clone.dir)
	b, err = clone.read("net", "origin/ahead")
	check("in a shallow clone", b, err)
}

// Reading the base changes nothing the user has, runs none of their hooks and
// filters, and reads their own repository whatever a hook's environment says.
func TestLeavesTheRepositoryAlone(t *testing.T) {
	r := newRepo(t)
	ran := filepath.Join(t.TempDir(), "ran")
	r.project("net", "v1")
	r.write(".gitignore", "ignored\n")
	r.write(".gitattributes", "* filter=synthetic\n")
	r.commit()
	// From here on, a hook or a filter that runs leaves a file.
	touch := "touch '" + ran + "'"
	for _, key := range []string{"filter.synthetic.smudge", "filter.synthetic.clean", "filter.synthetic.process", "core.fsmonitor"} {
		r.git("config", key, touch+"; cat")
	}
	for _, hook := range []string{"post-checkout", "post-index-change", "reference-transaction", "pre-commit"} {
		p := filepath.Join(r.dir, ".git", "hooks", hook)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+touch+"\n"), 0o700); err != nil { //nolint:gosec // G306: a hook has to be executable
			t.Fatal(err)
		}
	}
	// Staged, unstaged, untracked and ignored changes.
	r.write("net/lab.yaml", "staged")
	r.git("-c", "core.fsmonitor=false", "-c", "filter.synthetic.clean=cat", "-c", "filter.synthetic.process=", "add", "net/lab.yaml")
	r.write("net/lab.yaml", "unstaged")
	r.write("untracked", "x")
	r.write("ignored", "x")
	_ = os.Remove(ran)

	before := everything(t, r.dir)
	b, err := r.read("net", "HEAD")
	r.wantCopy(b, err, copied("v1"))
	if got := everything(t, r.dir); !maps.Equal(got, before) {
		t.Errorf("reading the base changed the repository:\n%q\n%q", before, got)
	}
	if exists(ran) {
		t.Error("reading the base ran a hook or a filter")
	}
	for _, args := range [][]string{{"worktree", "list"}, {"stash", "list"}} {
		if out := r.git(args...); strings.Count(out, "\n") != 0 || (args[0] == "stash" && out != "") {
			t.Errorf("git %q: %s", args, out)
		}
	}

	// As from another repository's hook.
	other := newRepo(t)
	other.project("net", "another repository's")
	other.commit()
	t.Setenv("GIT_DIR", filepath.Join(other.dir, ".git"))
	t.Setenv("GIT_WORK_TREE", other.dir)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(other.dir, ".git", "index"))
	b, err = r.read("net", "HEAD")
	r.wantCopy(b, err, copied("v1"))
	if b.Folder != "net" {
		t.Errorf("folder %q", b.Folder)
	}
}

// everything is each file of a folder, .git included, with its content, mode
// and time.
func everything(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := os.DirFS(dir)
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		s := fmt.Sprint(fi.Mode(), fi.ModTime().UnixNano())
		if fi.Mode().IsRegular() {
			b, err := fs.ReadFile(root, p)
			if err != nil {
				return err
			}
			s += string(b)
		}
		out[p] = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEnvironment(t *testing.T) {
	got := environment([]string{"PATH=/bin", "GIT_DIR=/x", "GIT_INDEX_FILE=/y", "GIT_NO_LAZY_FETCH=0", "GIT_CONFIG_COUNT=1", "HOME=/h"})
	for _, want := range []string{"PATH=/bin", "HOME=/h", "GIT_CONFIG_COUNT=1", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none", "GIT_TERMINAL_PROMPT=0"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s isn't in %q", want, got)
		}
	}
	for _, e := range got {
		if strings.HasPrefix(e, "GIT_DIR=") || strings.HasPrefix(e, "GIT_INDEX_FILE=") || e == "GIT_NO_LAZY_FETCH=0" {
			t.Errorf("git still gets %s", e)
		}
	}
}

// A commit can hold a folder that git takes for a repository of its own, with
// a config and objects that whoever wrote it chose. It's never read as one.
func TestAFolderThatLooksLikeARepository(t *testing.T) {
	r := newRepo(t)
	r.write("net/policy.hujson", "{}")
	r.write("net/lab.yaml", "version: 1\n")
	r.commit()
	net := filepath.Join(r.dir, "net")
	r.git("init", "-q", "--bare", net)
	r.git("--git-dir="+net, "config", "core.bare", "false")
	r.git("--git-dir="+net, "config", "core.worktree", ".")
	if b, err := r.read("net", "HEAD"); err == nil || !strings.Contains(err.Error(), "bare repository") {
		t.Errorf("read %+v, %v; want git to refuse the folder", b, err)
	}
}
