// Package gitbase reads a project as it was at a git commit, for
// `tailsuite diff` (decision 0051).
//
// It runs the git binary, never through a shell, and only commands that read
// objects. There's no checkout, worktree, stash or archive, so no hook or
// filter runs, and the user's files, index and .git stay as they are. It
// never fetches.
package gitbase

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// tofuDir is the project's folder whose files OpenTofu reads.
const tofuDir = "tofu"

// Base is a project as a commit has it, copied to a temporary folder.
type Base struct {
	// Ref is the base as the user named it, and Commit the full ID it had.
	// Only the ID was used to read, so a ref that moves changes nothing.
	Ref    string
	Commit string
	// Folder is the project's folder in the repository, with forward
	// slashes, or "." at its top.
	Folder string
	// Dir is the temporary folder that holds the copy. Close removes it.
	Dir string
	// Warnings are what may make the comparison mean something else than its
	// reader expects.
	Warnings []string
}

// Close removes the copy, and whatever a run has put beside it.
func (b *Base) Close() error { return os.RemoveAll(b.Dir) }

// String names the base for a person: origin/main (abc1234).
func (b *Base) String() string { return b.Ref + " (" + b.Commit[:7] + ")" }

// Path names a file or folder of the base as git does: origin/main:net/lab.yaml.
func (b *Base) Path(elem ...string) string {
	return b.Ref + ":" + path.Join(append([]string{b.Folder}, elem...)...)
}

var fullID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// CheckRef refuses a ref before git sees it: one git would read as an
// option, or that can't be shown as it is.
func CheckRef(ref string) error {
	switch {
	case ref == "":
		return errors.New("the base is empty: name a commit, such as origin/main")
	case strings.HasPrefix(ref, "-"):
		return fmt.Errorf("the base %q starts with a hyphen, so it can't be a git ref", ref)
	case !printable(ref):
		return fmt.Errorf("the base %q has a character that can't be printed, so it isn't a git ref", ref)
	}
	return nil
}

// printable says whether every character of s can be shown as it is: no line
// break, no escape, no invalid UTF-8.
func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// Read copies what a lab needs of the project in dir, as the commit ref
// names has it: the policy, lab.yaml, and the files directly in tofu/. The
// caller closes the result.
func Read(ctx context.Context, dir, ref string) (_ *Base, err error) {
	if err := CheckRef(ref); err != nil {
		return nil, err
	}
	// git finds the repository from the real folder, not from a symlink to it.
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	g := git{dir: real}
	folder, err := g.folder(ctx)
	if err != nil {
		return nil, err
	}
	b := &Base{Ref: ref, Folder: folder}
	if b.Commit, err = g.resolve(ctx, ref); err != nil {
		return nil, err
	}
	if b.Dir, err = os.MkdirTemp("", "tailsuite-base-"); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = b.Close()
		}
	}()
	if err := g.copyOut(ctx, b); err != nil {
		return nil, err
	}
	behind, err := g.lacks(ctx, b.Commit)
	if err != nil {
		return nil, err
	}
	if behind {
		b.Warnings = append(b.Warnings, fmt.Sprintf("this branch lacks some of the commits in %s, so what they changed shows here the other way round; merge or rebase first, or name an earlier commit", b))
	}
	if exists(filepath.Join(real, filepath.FromSlash(project.TFVarsFile))) && !exists(filepath.Join(b.Dir, filepath.FromSlash(project.TFVarsFile))) {
		b.Warnings = append(b.Warnings, fmt.Sprintf("%s isn't in %s (is it gitignored?), so the base has none of the tags it gives devices", project.TFVarsFile, b))
	}
	return b, nil
}

func exists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

// git runs git on one folder.
type git struct{ dir string }

// failed is a git command that ran and said no.
type failed struct {
	code int
	msg  string
}

func (f *failed) Error() string {
	if f.msg == "" {
		return fmt.Sprintf("git exited %d", f.code)
	}
	return "git: " + f.msg
}

// located are the variables that point git at a repository, an index or an
// object store. A git hook has them set, for its own repository.
var located = []string{
	"GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_PREFIX", "GIT_INDEX_FILE",
	"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH", "GIT_NAMESPACE",
	"GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE",
}

// environment is the user's own without what points git elsewhere, and with
// what keeps it from fetching, asking or writing. No protocol is allowed, for
// a git too old to know GIT_NO_LAZY_FETCH. A commit is read as its ID says,
// whatever refs/replace holds.
func environment(user []string) []string {
	set := []string{
		"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none", "GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "LC_ALL=C",
	}
	drop := slices.Clone(located)
	for _, s := range set {
		name, _, _ := strings.Cut(s, "=")
		drop = append(drop, name)
	}
	out := slices.DeleteFunc(slices.Clone(user), func(e string) bool {
		name, _, _ := strings.Cut(e, "=")
		return slices.Contains(drop, name)
	})
	return append(out, set...)
}

// run returns what git prints. A git that ran and failed is a *failed.
func (g git) run(ctx context.Context, stdin string, args ...string) (string, error) {
	// A commit can hold a folder with a HEAD, config, objects and refs of its
	// own. git takes such a folder for a bare repository, and then whoever
	// wrote it chooses the config, and what every commit ID leads to. This
	// has git refuse one that nothing names.
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.dir, "-c", "safe.bareRepository=explicit"}, args...)...) //nolint:gosec // G204: git, with arguments and no shell; a ref is checked first
	cmd.Env = environment(os.Environ())
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 5 * time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return "", fmt.Errorf("interrupted: %w", ctx.Err())
	case errors.Is(err, exec.ErrNotFound):
		return "", errors.New("reading the base needs git, and there's no git on PATH")
	case errors.As(err, &exit):
		return out.String(), &failed{code: exit.ExitCode(), msg: strings.TrimPrefix(strings.TrimSpace(errOut.String()), "fatal: ")}
	case err != nil:
		return "", fmt.Errorf("running git: %w", err)
	}
	return out.String(), nil
}

// folder is where g.dir is in its repository.
func (g git) folder(ctx context.Context) (string, error) {
	out, err := g.run(ctx, "", "rev-parse", "--is-inside-work-tree", "--show-prefix")
	if f := (*failed)(nil); errors.As(err, &f) {
		return "", fmt.Errorf("%s can't be compared with a commit: %w", g.dir, err)
	}
	if err != nil {
		return "", err
	}
	inside, prefix, _ := strings.Cut(out, "\n")
	if inside != "true" {
		return "", fmt.Errorf("%s isn't in a git repository's working tree, so there's no commit to compare it with", g.dir)
	}
	prefix = strings.TrimSuffix(prefix, "\n")
	if strings.Contains(prefix, "\n") {
		return "", fmt.Errorf("%q has a line break in its name, which git's object names can't hold", prefix)
	}
	return path.Clean(prefix), nil
}

// resolve turns a checked ref into one full commit ID.
func (g git) resolve(ctx context.Context, ref string) (string, error) {
	out, err := g.run(ctx, "", "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	f := (*failed)(nil)
	if err != nil && !errors.As(err, &f) {
		return "", err
	}
	// A range prints an ID for each end, and fails.
	id := strings.TrimSuffix(out, "\n")
	if err != nil || !fullID.MatchString(id) {
		return "", fmt.Errorf("%q names no commit in this repository. If it's on a remote, git fetch it first: tailsuite never fetches", ref)
	}
	return id, nil
}

// lacks says whether HEAD is missing commits that the base has. A shallow
// clone can't tell, and neither can a branch with no commit.
func (g git) lacks(ctx context.Context, commit string) (bool, error) {
	f := (*failed)(nil)
	out, err := g.run(ctx, "", "rev-parse", "--is-shallow-repository")
	if err != nil && !errors.As(err, &f) {
		return false, err
	}
	if err != nil || strings.TrimSpace(out) != "false" {
		return false, nil
	}
	_, err = g.run(ctx, "", "merge-base", "--is-ancestor", commit, "HEAD")
	if err != nil && !errors.As(err, &f) {
		return false, err
	}
	return err != nil && f.code == 1, nil
}

// object is what a path in the commit leads to.
type object struct{ id, kind string }

// errNothing is a path the commit doesn't have.
var errNothing = errors.New("it isn't there")

// at follows a path inside the commit, through any symlink git has there. The
// filesystem is never followed.
func (g git) at(ctx context.Context, b *Base, elem ...string) (object, error) {
	name := path.Join(append([]string{b.Folder}, elem...)...)
	if name == "." {
		name = ""
	}
	out, err := g.run(ctx, b.Commit+":"+name+"\n", "cat-file", "--batch-check=%(objectname) %(objecttype)", "--follow-symlinks")
	if err != nil {
		return object{}, err
	}
	// <id> <type>, or what stopped it: "<name> missing", "symlink <size>",
	// "dangling <size>", "loop <size>", "notdir <size>".
	line, _, _ := strings.Cut(out, "\n")
	first, last := line, ""
	if i := strings.LastIndexByte(line, ' '); i >= 0 {
		first, last = line[:i], line[i+1:]
	}
	switch {
	case fullID.MatchString(first) && (last == "blob" || last == "tree"):
		return object{id: first, kind: last}, nil
	case last == "missing" && !fullID.MatchString(first):
		return object{}, errNothing
	case first == "symlink":
		return object{}, errors.New("it's a symlink that leaves the repository")
	case first == "dangling":
		return object{}, errors.New("it's a symlink to something the commit doesn't have")
	case first == "loop":
		return object{}, errors.New("it's a symlink that leads back to itself")
	case first == "notdir":
		return object{}, errors.New("it's a symlink through something that isn't a folder")
	}
	// A symlink to a submodule, or an object that a partial clone left out.
	return object{}, errors.New("its contents aren't in this repository: it leads to a submodule, or this clone left them out")
}

// entries are the names in a folder of the commit, with each one's mode.
func (g git) entries(ctx context.Context, tree string) (names []string, modes map[string]string, err error) {
	// Without --full-tree it lists the current folder of the tree it's given.
	out, err := g.run(ctx, "", "ls-tree", "--full-tree", "-z", tree)
	if err != nil {
		return nil, nil, err
	}
	modes = map[string]string{}
	for e := range strings.SplitSeq(strings.TrimSuffix(out, "\x00"), "\x00") {
		if e == "" {
			continue
		}
		meta, name, ok := strings.Cut(e, "\t")
		mode, _, ok2 := strings.Cut(meta, " ")
		if !ok || !ok2 {
			return nil, nil, fmt.Errorf("git ls-tree printed %q", e)
		}
		names = append(names, name)
		modes[name] = mode
	}
	return names, modes, nil
}

// Git's modes for what isn't a file or a symlink.
const (
	modeTree      = "040000"
	modeSubmodule = "160000"
)

// copyOut writes the project's files into b.Dir.
func (g git) copyOut(ctx context.Context, b *Base) error {
	in := func(p string, err error) error { return fmt.Errorf("%s: %w", b.Path(p), err) }
	none := fmt.Errorf("%s has no tailsuite project in %s, so there's nothing to compare with", b, folderName(b.Folder))
	root, err := g.at(ctx, b)
	if errors.Is(err, errNothing) {
		return none
	}
	if err != nil {
		return in("", err)
	}
	if root.kind != "tree" {
		return none
	}
	names, modes, err := g.entries(ctx, root.id)
	if err != nil {
		return in("", err)
	}
	var missing []string
	for _, name := range []string{project.PolicyFile, project.LabFile} {
		if !slices.Contains(names, name) {
			missing = append(missing, name)
		}
	}
	switch len(missing) {
	case 2:
		return none
	case 1:
		return fmt.Errorf("%s isn't a complete tailsuite project: %s is missing", b.Path(), missing[0])
	}
	submodule := errors.New("it's a submodule, so its contents aren't in this repository")
	for _, name := range []string{project.PolicyFile, project.LabFile} {
		if modes[name] == modeSubmodule {
			return in(name, submodule)
		}
		o, err := g.at(ctx, b, name)
		if err == nil && o.kind != "blob" {
			err = errors.New("it's a folder, not a file")
		}
		if err == nil {
			err = g.write(ctx, o, b.Dir, name)
		}
		if err != nil {
			return in(name, err)
		}
	}

	if !slices.Contains(names, tofuDir) {
		return nil // as a project without one: what reads it says so
	}
	if modes[tofuDir] == modeSubmodule {
		return in(tofuDir, submodule)
	}
	tofu, err := g.at(ctx, b, tofuDir)
	if err == nil && tofu.kind != "tree" {
		err = errors.New("it's a file, not a folder")
	}
	if err != nil {
		return in(tofuDir, err)
	}
	if names, modes, err = g.entries(ctx, tofu.id); err != nil {
		return in(tofuDir, err)
	}
	dir := filepath.Join(b.Dir, tofuDir)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for _, name := range names {
		if !plain(name) {
			return fmt.Errorf("%s holds the name %q, which isn't a plain file name", b.Path(tofuDir), name)
		}
		switch modes[name] {
		case modeTree:
			continue // OpenTofu reads no folder in it
		case modeSubmodule:
			return in(tofuDir+"/"+name, submodule)
		}
		o, err := g.at(ctx, b, tofuDir, name)
		if err == nil && o.kind == "tree" {
			continue // a symlink to a folder
		}
		if err == nil {
			err = g.write(ctx, o, dir, name)
		}
		if err != nil {
			return in(tofuDir+"/"+name, err)
		}
	}
	return nil
}

func folderName(folder string) string {
	if folder == "." {
		return "its top folder"
	}
	return folder + "/"
}

// plain says whether a name from a commit is one path element here, on any
// system. git's own tools don't write most other names, but a commit can hold
// them. A name that can't be printed is refused too: at asks git for one name
// a line, so a line break would get another file's contents, and an escape
// would reach the terminal in a message.
func plain(name string) bool {
	return printable(name) && name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`) && filepath.IsLocal(name) && filepath.Base(name) == name
}

// write copies a blob, as it's stored, into a new file with a plain name. A file that's already
// there is never written through.
func (g git) write(ctx context.Context, o object, dir, name string) error {
	content, err := g.run(ctx, "", "cat-file", "blob", o.id)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a plain name, in the folder this package made
	if errors.Is(err, fs.ErrExist) {
		return errors.New("the commit has two files whose names are one here")
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	return errors.Join(err, f.Close())
}
