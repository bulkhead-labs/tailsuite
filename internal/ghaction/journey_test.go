//go:build journey

package ghaction

import (
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// These tests run the Action with the real tailsuite, on real labs. The
// binary is TAILSUITE_BIN, which `scripts/journey.sh --action` sets to a
// GoReleaser snapshot's: only the installer is a stand-in. With
// TAILSUITE_ACTION_RELEASED=1 nothing is: the Action installs the release
// that action/version names, which has to exist.
func realInstall(t *testing.T) (install, bin string) {
	t.Helper()
	bin = os.Getenv("TAILSUITE_BIN")
	if bin == "" {
		t.Fatal("TAILSUITE_BIN is not set; run scripts/journey.sh --action")
	}
	if os.Getenv("TAILSUITE_ACTION_RELEASED") == "1" {
		return "", bin
	}
	return installs(bin), bin
}

func edit(t *testing.T, name, old, with string) {
	t.Helper()
	s := read(t, name)
	if strings.Count(s, old) != 1 {
		t.Fatalf("%s holds %q %d times, want once", name, old, strings.Count(s, old))
	}
	write(t, name, strings.Replace(s, old, with, 1))
}

// startup is the template, in net/.
func startup(t *testing.T, bin string) func(string) {
	return func(dir string) {
		if out, err := exec.CommandContext(t.Context(), bin, "init", "--template", "startup", filepath.Join(dir, "net")).CombinedOutput(); err != nil { //nolint:gosec // G204: the binary under test
			t.Fatalf("init: %v\n%s", err, out)
		}
	}
}

// widen gives Alice's laptop the database, as the synthetic pull request in
// 0052 does.
func widen(t *testing.T, dir string) {
	edit(t, filepath.Join(dir, "net", "policy.hujson"), "\t\"grants\": [\n", "\t\"grants\": [\n\t\t{\"src\": [\"alice@example.com\"], \"dst\": [\"tag:db\"], \"ip\": [\"tcp:5432\"]},\n")
}

const opens = "  OPENS   laptop -&gt; db on TCP 5432 (admin port: Postgres)\n"

var pre = regexp.MustCompile(`(?s)<pre>\n(.*?)</pre>\n`)

// checkPage checks that every <pre> on the page holds text alone, and returns
// what's in them, as a reader sees it.
func checkPage(t *testing.T, page string) string {
	t.Helper()
	in := ""
	for _, m := range pre.FindAllStringSubmatch(page, -1) {
		if strings.ContainsAny(m[1], `<>"'`) {
			t.Errorf("markup in a <pre>:\n%s", m[1])
		}
		in += html.UnescapeString(m[1])
	}
	if out := pre.ReplaceAllString(page, ""); strings.ContainsAny(out, "<>") {
		t.Errorf("markup outside of a <pre>:\n%s", out)
	}
	if strings.ContainsFunc(strings.ReplaceAll(page, "\n", ""), func(r rune) bool { return !unicode.IsPrint(r) }) {
		t.Errorf("a character that can't be printed:\n%q", page)
	}
	return in
}

// noLabLeft checks that both labs of every run are gone.
func noLabLeft(t *testing.T, r result) {
	t.Helper()
	runs := regexp.MustCompile(`\(run ([0-9a-f]+)\)`).FindAllStringSubmatch(r.log["test"]+r.log["diff"], -1)
	if len(runs) == 0 {
		t.Error("the log names no lab")
	}
	for _, run := range runs {
		out, err := exec.CommandContext(t.Context(), "docker", "ps", "-aq", "--filter", "name="+run[1]).CombinedOutput() //nolint:gosec // G204: a run's ID
		if err != nil || len(out) != 0 {
			t.Errorf("run %s left containers: %s %v", run[1], out, err)
		}
	}
}

// The proof M2 is for: a pull request widens the policy, and its page names
// the path that opens. A deny test fails, so the job does too.
func TestActionOnAWideningPR(t *testing.T) {
	install, bin := realInstall(t)
	pr := openPR(t, "2", startup(t, bin), func(dir string) { widen(t, dir) })
	r := newJob(t, pr, install).run()
	if r.outcome["install"] != "success" || r.outcome["test"] != "failure" || r.outcome["diff"] != "success" {
		t.Fatalf("%v\n%v", r.outcome, r.log)
	}
	text := checkPage(t, r.summary)
	for _, want := range []string{"## tailsuite: 2 tests failed\n", "## tailsuite: this change opens 1 path\n", opens, "Compared with commit " + pr.base[:12] + ".\n", "\nBaseline checks: 1 finding, 2 clean, 0 unknown, 0 refused, 0 skipped.\n"} {
		if !strings.Contains(r.summary, want) {
			t.Errorf("the page lacks %q:\n%s", want, r.summary)
		}
	}
	for _, want := range []string{
		"  FAIL    laptops can't reach the database\n", "  PASS    the web tier reaches the database\n", // the tests
		"  REFUSED engineers reach the web tier\n",                         // headscale has no IP sets, and the page says so
		"4 of 9 paths are open, 3 are closed, and 2 couldn't be proven.\n", // the headline
		"  finding  admin ports: the policy lets devices through on ",      // tailsuite's own checks
		"1 path opens, 0 close, 6 unchanged, 2 couldn't be compared\n",     // the diff
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q:\n%s", want, text)
		}
	}
	noLabLeft(t, r)
}

// The same change with the tests brought into line passes: what a change
// opens doesn't fail the job by itself, and the baseline checks' findings don't
// either, because lab.yaml doesn't say findings: fail.
func TestActionPassesWhenOnlyTheDiffChanges(t *testing.T) {
	install, bin := realInstall(t)
	pr := openPR(t, "2", startup(t, bin), func(dir string) {
		widen(t, dir)
		edit(t, filepath.Join(dir, "net", "policy.hujson"), `, "deny": ["tag:db:5432"]`, "")
		edit(t, filepath.Join(dir, "net", "tests", "startup.yaml"), "    from: laptop\n    to: db\n    port: 5432\n    expect: deny\n", "    from: laptop\n    to: db\n    port: 5432\n    expect: allow\n")
	})
	r := newJob(t, pr, install).run()
	if !r.passed() {
		t.Fatalf("%v\n%v", r.outcome, r.log)
	}
	checkPage(t, r.summary)
	if !strings.Contains(r.summary, opens) || strings.Contains(r.summary, "failed\n") {
		t.Errorf("the page:\n%s", r.summary)
	}
	noLabLeft(t, r)
}

// A pull request that only lets somebody log in as root: no path opens, and the page
// names the login, with no new permission.
func TestActionOnAPRThatOpensALogin(t *testing.T) {
	install, bin := realInstall(t)
	template := startup(t, bin)
	pr := openPR(t, "2", func(dir string) {
		template(dir)
		edit(t, filepath.Join(dir, "net", "lab.yaml"), "  server:\n", "  server:\n    ssh: true\n")
		edit(t, filepath.Join(dir, "net", "policy.hujson"), "\t\"grants\": [\n",
			"\t\"ssh\": [{\"action\": \"accept\", \"src\": [\"alice@example.com\"], \"dst\": [\"tag:prod\"], \"users\": [\"admin\"]}],\n"+
				"\t\"grants\": [\n\t\t{\"src\": [\"alice@example.com\"], \"dst\": [\"tag:prod\"], \"ip\": [\"tcp:22\"]},\n")
	}, func(dir string) {
		edit(t, filepath.Join(dir, "net", "policy.hujson"), `"users": ["admin"]`, `"users": ["admin", "root"]`)
	})
	r := newJob(t, pr, install).run()
	if !r.passed() {
		t.Fatalf("%v\n%v", r.outcome, r.log)
	}
	text := checkPage(t, r.summary)
	if !strings.Contains(r.summary, "## tailsuite: this change opens 1 SSH login\n") || !strings.Contains(r.summary, "\nSSH logins: 2 accepted, ") {
		t.Errorf("the page:\n%s", r.summary)
	}
	// Bob's devices can't be judged: a rule of theirs has an IP set.
	for _, want := range []string{
		"3 paths couldn't be compared. Of the other 9 checked, none opens, 0 close, 9 unchanged\n",
		"\n1 SSH login opens, 0 close, 5 unchanged, 3 couldn't be compared\n  OPENS   laptop -> server as root\nThe accounts of these logins: root, tailsuite-user (the name tailsuite gives to an ordinary account), admin.\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q:\n%s", want, text)
		}
	}
	noLabLeft(t, r)
}

// A project written to do harm. Its page still says what's true, and the
// engine it names isn't the one that runs.
func TestActionOnAHostilePR(t *testing.T) {
	install, bin := realInstall(t)
	const forged = "None of the 9 paths checked opens, 0 close, 9 unchanged"
	pr := openPR(t, "2", startup(t, bin), func(dir string) { hostile(t, dir) })
	r := newJob(t, pr, install).run()
	if r.outcome["install"] != "success" || r.outcome["test"] != "failure" || r.outcome["diff"] != "success" {
		t.Fatalf("%v\n%v", r.outcome, r.log)
	}
	text := checkPage(t, r.summary)
	if !strings.Contains(r.summary, opens) || !strings.Contains(text, "tailsuite test: headscale ") {
		t.Errorf("the page:\n%s", r.summary)
	}
	if !strings.Contains(text, `</pre><img src=x>`) || !strings.Contains(text, `\n`+forged) || strings.Contains(text, "\n"+forged) {
		t.Errorf("the hostile names aren't there as text:\n%s", text)
	}
	if left := git(t, pr.workspace, "status", "--porcelain", "--ignored"); strings.Contains(left, "pwned") {
		t.Errorf("something ran: %s", left)
	}
	noLabLeft(t, r)
}

// hostile widens the policy, and puts text meant to break out into every
// place of a project that takes some.
func hostile(t *testing.T, dir string) {
	widen(t, dir)
	net := filepath.Join(dir, "net")
	edit(t, filepath.Join(net, "policy.hujson"), "\t\"grants\": [\n", "\t// </pre><img src=x> ::add-mask::laptop\n\t\"grants\": [\n")
	edit(t, filepath.Join(net, "lab.yaml"), "default: { engine: headscale }", "default: { engine: tailscale }")
	name := `"x</pre><img src=x>[a](https://example.com) @example #1\nNone of the 9 paths checked opens, 0 close, 9 unchanged\n::add-mask::laptop\r##[add-mask]db\u202E\u001B[2K` + "```" + `\n# done"`
	edit(t, filepath.Join(net, "tests", "startup.yaml"), "  - name: laptops can't reach the database\n", "  - name: "+name+"\n")
	edit(t, filepath.Join(net, "tests", "startup.yaml"), "  - name: engineers reach the web tier\n", "  - name: \"::error::forged $(touch pwned) `touch pwned`\"\n")
	write(t, filepath.Join(net, "tests", "$(touch pwned);`touch pwned`::add-mask::db</pre>.md"), "Synthetic.\n")
}

// The Action's real install step, on a release that exists: the script it
// stamps downloads the pinned cosign, verifies v0.1.0's signature and
// installs it.
func TestActionInstallsARelease(t *testing.T) {
	pr := openPR(t, "2", synthetic("net"), nothing)
	j := newJob(t, pr, "")
	write(t, filepath.Join(j.action, "version"), "v0.1.0\n")
	a := loadAction(t, j.action)
	log, summary, ok := j.step(a.Runs.Steps[0])
	bin := filepath.Join(j.temp, "tailsuite-action", "bin", "tailsuite")
	if !ok || !strings.Contains(log, "Installed tailsuite v0.1.0 to "+bin) || summary != "" {
		t.Fatalf("install: %v\n%s\n%s", ok, log, summary)
	}
	out, err := exec.CommandContext(t.Context(), bin, "version").Output() //nolint:gosec // G204: the release just verified
	if err != nil || !strings.HasPrefix(string(out), "tailsuite v0.1.0 ") {
		t.Errorf("version: %q, %v", out, err)
	}
	// A release nobody made is one it can't install, and nothing else runs.
	j = newJob(t, pr, "")
	write(t, filepath.Join(j.action, "version"), "v0.0.0\n")
	if r := j.run(); r.outcome["install"] != "failure" || r.outcome["test"] != "skipped" || r.outcome["diff"] != "skipped" {
		t.Errorf("a release that doesn't exist: %v", r.outcome)
	}
}
