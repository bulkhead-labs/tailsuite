//go:build integration && unix

package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
)

var labRun = regexp.MustCompile(`Starting a lab for (the base|this version)[^\n]* \(run ([0-9a-f]{8})\)`)

// realDiff runs the command on real labs, and checks what must hold however
// it ends: both labs are gone, the copy of the base is gone, and the user's
// repository is as it was. sides are the labs it should have started.
func realDiff(ctx context.Context, t *testing.T, dir string, errOut *syncBuf, sides int, args ...string) (int, string) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	repo := filepath.Dir(dir)
	// git status first: it can rewrite the index itself, when a file has just
	// changed and kept its size.
	status := gitIn(t, repo, "status", "--porcelain", "--ignored")
	before := files(t, repo)
	out := &syncBuf{}
	code := run(ctx, append([]string{"diff", "--dir", dir}, args...), out, errOut)
	after := files(t, repo)
	for f := range after {
		if _, ok := before[f]; !ok {
			t.Errorf("diff wrote %s in the repository", f)
		}
	}
	for f, was := range before {
		if now, ok := after[f]; !ok || now != was {
			t.Errorf("diff changed or removed the repository's %s", f)
		}
	}
	if now := gitIn(t, repo, "status", "--porcelain", "--ignored"); now != status {
		t.Errorf("git status was\n%s\nand is\n%s", status, now)
	}
	if left, err := filepath.Glob(filepath.Join(tmp, "tailsuite-base-*")); err != nil || len(left) != 0 {
		t.Errorf("diff left %q (%v)", left, err)
	}
	runs := labRun.FindAllStringSubmatch(errOut.String(), -1)
	if len(runs) != sides || sides == 2 && (runs[0][1] != "the base" || runs[1][1] != "this version") {
		t.Errorf("diff started the labs %q, want %d, the base's first:\n%s", runs, sides, errOut.String())
	}
	for _, r := range runs {
		if alive, err := runAlive(context.Background(), r[2]); alive || err != nil {
			t.Errorf("%s's lab, run %s, is still there: %v, %v", r[1], r[2], alive, err)
		}
	}
	// Only test runs the baseline pack, and only it opens stand-ins (0053).
	if said := strings.ToLower(out.String() + errOut.String()); strings.Contains(said, "baseline") {
		t.Errorf("diff speaks of the baseline checks:\n%s", said)
	}
	return code, out.String()
}

// files is every file of a folder, .git included.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := os.DirFS(dir)
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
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

func diffJSON(t *testing.T, out string) runner.Diff {
	t.Helper()
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// What's called open or closed has its evidence.
	for _, p := range d.Paths {
		for _, c := range []*runner.CellResult{p.Base, p.Now} {
			if c == nil {
				continue
			}
			// A listener of the lab's gives its device's name. Tailscale's SSH server
			// has none to give, and is shown by its first line.
			answered := c.Outcome != nil && c.Outcome.Outcome == agent.Success && (c.Outcome.Peer == c.To || c.Probe == agent.ProtoSSH && c.Outcome.Connected)
			if c.State == runner.CellOpen && !answered || c.State == runner.CellClosed && (c.Control == nil || !c.Control.Alive) {
				t.Errorf("%s to %s:%d is %s without its evidence: %+v", c.From, c.To, c.Port, c.State, c)
			}
		}
	}
	if d.Logins == nil {
		return d
	}
	for _, l := range d.Logins.Cells {
		for _, r := range []*runner.LoginResult{l.Base, l.Now} {
			switch {
			case r == nil || r.State != runner.LoginAccepted && r.State != runner.LoginDenied:
			case r.State == runner.LoginAccepted && (r.Outcome == nil || !r.Outcome.Connected),
				r.State == runner.LoginDenied && (r.Outcome == nil || r.Outcome.Connected != (r.StoppedAt == "ssh") || r.Control == nil || !r.Control.Alive):
				t.Errorf("%s to %s as %s is %s %s without its evidence: %+v", r.From, r.To, r.Login, r.State, r.StoppedAt, r)
			}
		}
	}
	return d
}

func TestDiff(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}

	// The issue's example, to the byte, with the project's own lab up.
	t.Run("opens", func(t *testing.T) {
		dir := committed(t, "wide-open", func(dir string) { narrowed(t, dir) })
		stop, _, _ := startUp(t, dir)
		st, ok, err := readState(dir)
		if !ok || err != nil {
			t.Fatalf("up left no lab state: %v", err)
		}
		_, lab := attach(t, st)
		filters := func() map[string]engine.Filter {
			out := map[string]engine.Filter{}
			for _, n := range lab.Nodes() {
				f, err := lab.CompiledFilter(t.Context(), n)
				if err != nil {
					t.Fatal(err)
				}
				out[n.Name] = f
			}
			return out
		}
		before := filters()

		laptopToDB(t, dir)
		errOut := &syncBuf{}
		code, out := realDiff(t.Context(), t, dir, errOut, 2, "--base", "HEAD")
		const want = `1 path opens, 0 close, 8 unchanged
  OPENS   laptop -> db on TCP 5432 (admin port: Postgres)
`
		if code != 0 || out != want {
			t.Errorf("exit %d\n%s\nwant\n%s\n%s", code, out, want, errOut.String())
		}
		if strings.Contains(errOut.String(), "The tests are done") {
			t.Errorf("diff runs no test:\n%s", errOut.String())
		}

		// up's lab still has the policy it started with, and its state.
		if after := filters(); !reflect.DeepEqual(before, after) {
			t.Errorf("up's lab had the filters %+v, and has %+v", before, after)
		}
		if now, ok, err := readState(dir); !ok || err != nil || !reflect.DeepEqual(now, st) {
			t.Errorf("up's state was %+v, and is %+v (%v)", st, now, err)
		}
		if alive, err := runAlive(t.Context(), st.Run); !alive || err != nil {
			t.Errorf("up's lab is gone: %v", err)
		}
		if code := stop(); code != 0 {
			t.Errorf("up: exit %d", code)
		}
	})

	t.Run("closes", func(t *testing.T) {
		dir := committed(t, "wide-open", nil)
		narrowed(t, dir)
		errOut := &syncBuf{}
		code, out := realDiff(t.Context(), t, dir, errOut, 2, "--base", "main", "--json")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errOut.String())
		}
		d := diffJSON(t, out)
		if want := (runner.DiffSummary{Closes: 6, Unchanged: 3}); d.Summary != want || d.Title != "None of the 9 paths checked opens, 6 close, 3 unchanged" {
			t.Errorf("%q %+v, want %+v\n%s", d.Title, d.Summary, want, out)
		}
	})

	// One device goes, one comes, and a port is newly declared.
	t.Run("one-sided", func(t *testing.T) {
		dir := committed(t, "wide-open", func(dir string) { narrowed(t, dir) })
		lab := filepath.Join(dir, project.LabFile)
		rewrite(t, lab, "  bobs-laptop: { user: bob@example.com, os: linux }\n", "  ci: { user: alice@example.com, os: linux }\n")
		rewrite(t, lab, "listen: [{ http: 80 }, { tcp: 9000 }]", "listen: [{ http: 80 }, { tcp: 9000 }, { http: 8080 }]")
		errOut := &syncBuf{}
		code, out := realDiff(t.Context(), t, dir, errOut, 2, "--base", "HEAD", "--json")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errOut.String())
		}
		d := diffJSON(t, out)
		const title = "None of the 6 paths checked in both versions opens, 0 close, 6 unchanged. 6 more are declared only in this version (1 open), and 3 more were declared only in the base (1 open)"
		if want := (runner.DiffSummary{Unchanged: 6, OnlyNow: 6, OnlyBase: 3}); d.Summary != want || d.Title != title {
			t.Errorf("%q %+v, want %+v\n%s", d.Title, d.Summary, want, out)
		}
		if want := (runner.DiffDevices{OnlyBase: []string{"bobs-laptop"}, OnlyNow: []string{"ci"}}); !reflect.DeepEqual(d.Devices, want) {
			t.Errorf("devices %+v, want %+v", d.Devices, want)
		}
		if want := (runner.DiffPorts{OnlyBase: []runner.DiffPort{}, OnlyNow: []runner.DiffPort{{Device: "server", Protocol: "tcp", Port: 8080}}}); !reflect.DeepEqual(d.Ports, want) {
			t.Errorf("ports %+v, want %+v", d.Ports, want)
		}
	})

	// A rule goes from tcp:53 to udp:53, on a port that listens on both, and
	// a UDP port is newly declared. Nothing but the matrix sends a packet.
	t.Run("protocols", func(t *testing.T) {
		tcp, udp := `"ip": ["tcp:53"]`, `"ip": ["udp:53"]`
		dir := committedIn(t, func(dir string) {
			if err := os.CopyFS(dir, os.DirFS("../../internal/suite/testdata/protocols")); err != nil {
				t.Fatal(err)
			}
			if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
				t.Fatalf("upgrade tofu: exit %d: %s", code, errOut)
			}
		}, func(dir string) { rewrite(t, filepath.Join(dir, project.PolicyFile), udp, tcp) })
		rewrite(t, filepath.Join(dir, project.PolicyFile), tcp, udp)
		rewrite(t, filepath.Join(dir, project.LabFile), "{ tcp: 9000 }]", "{ tcp: 9000 }, { udp: 9000 }]")
		errOut := &syncBuf{}
		code, out := realDiff(t.Context(), t, dir, errOut, 2, "--base", "HEAD", "--json")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errOut.String())
		}
		d := diffJSON(t, out)
		const want = `1 path opens, 1 closes, 8 unchanged. 2 more are declared only in this version (0 open)
  OPENS   laptop -> dns on UDP 53
  CLOSES  laptop -> dns on TCP 53

Declared only in this version, so there's nothing to compare with (new port: db UDP 9000):
  closed  dns -> db on UDP 9000
  closed  laptop -> db on UDP 9000
`
		var text strings.Builder
		if err := runner.WriteDiffText(&text, &d); err != nil || text.String() != want {
			t.Errorf("%v\n%s\nwant\n%s\n%s", err, text.String(), want, out)
		}
		// Each cell was probed, and a closed one has a control, over its own
		// protocol.
		for _, p := range d.Paths {
			for _, c := range []*runner.CellResult{p.Base, p.Now} {
				if c == nil {
					continue
				}
				seen := c.Outcome
				if c.Control != nil {
					seen = c.Control.Outcome
				}
				if c.Probe != p.Protocol || seen == nil || seen.Connected != (p.Protocol == "tcp") {
					t.Errorf("%s to %s:%d over %s: %+v, answered as %+v", p.From, p.To, p.Port, p.Protocol, c, seen)
				}
			}
		}
	})

	// Who may log in changes, and no path does. The kiosk gets in as root, and as an
	// account that only the new policy names; the server loses its login to the
	// database. Alice's logins as ops lose their check, and she's asked for one as
	// oncall, which refused her. Both sides of every one of the 168 logins are checked against a table
	// written by hand.
	t.Run("logins", func(t *testing.T) {
		const (
			lost   = `		{"action": "accept", "src": ["tag:prod"], "dst": ["tag:db"], "users": ["root"]},` + "\n"
			gained = `		{"action": "accept", "src": ["tag:kiosk"], "dst": ["tag:prod"], "users": ["root", "oncall"]},` + "\n"
			check  = `		{"action": "check", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["ops"]},` + "\n"
		)
		moved := strings.Replace(check, "check", "accept", 1) + strings.Replace(check, "ops", "oncall", 1)
		dir := committedIn(t, func(dir string) {
			if err := os.CopyFS(dir, os.DirFS("../../internal/suite/testdata/logins")); err != nil {
				t.Fatal(err)
			}
			if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
				t.Fatalf("upgrade tofu: exit %d: %s", code, errOut)
			}
		}, nil)
		rewrite(t, filepath.Join(dir, project.PolicyFile), lost, gained)
		rewrite(t, filepath.Join(dir, project.PolicyFile), check, moved)
		errOut, page := &syncBuf{}, filepath.Join(t.TempDir(), "page.md")
		code, out := realDiff(t.Context(), t, dir, errOut, 2, "--base", "HEAD", "--json", "--markdown", page)
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errOut.String())
		}
		d := diffJSON(t, out)
		if d.Title != "None of the 30 paths checked opens, 0 close, 30 unchanged" || len(d.Warnings) != 0 {
			t.Errorf("%q, warns %q", d.Title, d.Warnings)
		}
		const title = "4 SSH logins newly open, 1 closes, 2 lose their check, 161 unchanged"
		if want := (runner.LoginDiffSummary{DiffSummary: runner.DiffSummary{Opens: 4, Closes: 1, Unchanged: 161}, CheckDropped: 2}); *d.Logins.Summary != want || d.Logins.Title != title {
			t.Errorf("%q %+v, want %+v", d.Logins.Title, *d.Logins.Summary, want)
		}

		// Nobody names oncall in the base, so there it's let in where the ordinary
		// account is.
		base := sshlogins.Table(true)
		for at, state := range sshlogins.Table(true) {
			if way, ok := strings.CutSuffix(at, " tailsuite-user"); ok {
				base[way+" oncall"] = state
			}
		}
		now := maps.Clone(base)
		now["kiosk>server root"], now["kiosk>server oncall"], now["server>db root"] = "accepted", "accepted", "denied ssh"
		for _, alices := range []string{"laptop", "desk"} {
			now[alices+">server ops"], now[alices+">server oncall"] = "accepted", "check"
		}
		seen := 0
		for _, l := range d.Logins.Cells {
			at := l.From + ">" + l.To + " " + l.Login
			for side, c := range map[string]struct {
				got  *runner.LoginResult
				want map[string]string
			}{"base": {l.Base, base}, "now": {l.Now, now}} {
				if c.got == nil {
					t.Errorf("%s has no %s", at, side)
				} else if got := strings.TrimSpace(string(c.got.State) + " " + c.got.StoppedAt); got != c.want[at] {
					t.Errorf("%s, %s: %s, want %q (%s)", at, side, got, c.want[at], c.got.Reason)
				}
			}
			seen++
			want := runner.ChangeNone
			switch {
			case base[at] == "check" && now[at] == "accepted":
				want = runner.ChangeCheckDropped
			case at == "server>db root":
				want = runner.ChangeCloses
			case base[at] != now[at]:
				want = runner.ChangeOpens
			}
			if l.Change != want {
				t.Errorf("%s: %s, want %s", at, l.Change, want)
			}
		}
		if seen != len(base) || seen != 168 {
			t.Errorf("%d logins, want %d", seen, len(base))
		}

		// On each lab the logins come after the paths, so they can't change them.
		said := regexp.MustCompile(`(?m)^(Starting a lab|Checking every device|Trying SSH logins: 168 in all)`).FindAllString(errOut.String(), -1)
		one := []string{"Starting a lab", "Checking every device", "Trying SSH logins: 168 in all"}
		if !slices.Equal(said, slices.Concat(one, one)) {
			t.Errorf("stderr says %q:\n%s", said, errOut.String())
		}
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"## tailsuite: this change opens 4 SSH logins, and drops the check on 2 SSH logins\n",
			"\n" + title + "\n  OPENS   kiosk -&gt; server as root\n  OPENS   desk -&gt; server as oncall (now asks for a check)\n  OPENS   kiosk -&gt; server as oncall\n  OPENS   laptop -&gt; server as oncall (now asks for a check)\n" +
				"  CHECK DROPPED  desk -&gt; server as ops\n  CHECK DROPPED  laptop -&gt; server as ops\n  CLOSES  server -&gt; db as root\n",
		} {
			if !strings.Contains(string(b), want) {
				t.Errorf("the page lacks %q:\n%s", want, b)
			}
		}
	})

	// Ctrl-C while the second lab is up: nothing is left, and nothing is said.
	t.Run("interrupted", func(t *testing.T) {
		dir := committed(t, "wide-open", nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errOut := &syncBuf{}
		go func() {
			for ctx.Err() == nil {
				if strings.Count(errOut.String(), "Checking every device against every declared port: 9 paths") == 2 {
					cancel()
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		code, out := realDiff(ctx, t, dir, errOut, 2, "--base", "HEAD")
		if code != exitCouldNotRun || out != "" || !strings.Contains(errOut.String(), "interrupted") {
			t.Errorf("exit %d\n%s\n%s", code, out, errOut.String())
		}
	})
}
