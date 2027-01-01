//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// internetProject is a synthetic project with an exit node: Alice may use it, and
// Carol may not.
var internetProject = map[string]string{
	project.LabFile: `version: 1
users:
  alice@example.com: {}
  carol@example.com: {}
devices:
  laptop: { user: alice@example.com }
  desk: { user: carol@example.com }
  server: { os: linux, listen: [{ tcp: 443 }] }
  exit-1: { os: linux, exit_node: true }
`,
	project.PolicyFile: `{
	"tagOwners": {"tag:prod": ["alice@example.com"], "tag:exit": ["alice@example.com"]},
	"grants": [
		{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["443"]},
		{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["443"]},
	],
}`,
	project.TFVarsFile: `devices = {
  server = { tags = ["tag:prod"] }
  exit-1 = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }
}
`,
	filepath.Join("tests", "internet.yaml"): `version: 1
tests:
  - { name: Alice reaches the server, from: laptop, to: server, port: 443, expect: allow }
  - { name: Alice gets out, from: laptop, to: internet, port: 443, expect: allow }
  - { name: Carol stays in, from: desk, to: internet, port: 443, expect: deny }
  - { name: Carol stays in on the alternate port, from: desk, to: internet, port: 8443, expect: deny }
  - { name: the route went off, from: desk, to: internet, port: 1001, expect: deny }
  - { name: the filter was unreadable, from: desk, to: internet, port: 1002, expect: deny }
  - { name: nothing listened, from: desk, to: internet, port: 1003, expect: deny }
  - { name: nothing vouched, from: desk, to: internet, port: 1004, expect: deny }
  - { name: it went quiet, from: laptop, to: internet, port: 1005, expect: allow }
  - { name: never turned on, from: desk, to: internet, port: 1006, expect: deny }
`,
}

// The page of a project with an exit node: the internet's box, what shows that the
// stand-in was up, and why another path to it isn't proven, in words that don't speak
// of a LAN. It's the same page while it connects, while a run is on and once the lab
// is gone. The tests are planned for real, and the results are filled in. It needs
// Docker on Linux:
//
//	go test -tags ui -run TestTheInternetOnThePage ./internal/ui/
func TestTheInternetOnThePage(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the browser container writes here as another user
		t.Fatal(err)
	}
	for file, text := range internetProject {
		path := filepath.Join(src, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(src)
	if err != nil {
		t.Fatal(err)
	}
	planned, _ := planTemplate(t, p, suite.Options{})
	run := filledIn(t, p, suite.Options{}, func(path string) bool { return path == "laptop>server:443" || path == "laptop>internet:443" })
	half := func(cause, reason string) *runner.HalfResult {
		return &runner.HalfResult{Protocol: "tcp", Probe: "tcp", Saw: "unknown", Cause: cause, Reason: reason}
	}
	found := map[string]*runner.HalfResult{
		"the route went off":        half("route-down", "blocked, but the check that exit-1 is on as an exit node failed (synthetic), so the block may not be the policy's"),
		"the filter was unreadable": half("filter-unreadable", "blocked, but exit-1's packet filter couldn't be read"),
		"nothing listened":          half("target-refused", "the connection was refused"),
		"nothing vouched":           half("control-dead", "blocked, and nothing showed the stand-in up"),
		"it went quiet":             half("silent", "connected, and nothing came back"),
	}
	old := *run // as a build without exit nodes saved it: nothing of the internet
	old.Tests = nil
	for i := range run.Tests {
		tr := &run.Tests[i]
		if tr.To != "internet" {
			old.Tests = append(old.Tests, *tr)
			continue
		}
		for j := range tr.Pairs {
			pr := &tr.Pairs[j]
			switch h, ok := found[tr.Name]; {
			case ok:
				tr.Result, pr.Result, pr.Halves = runner.Unknown, runner.Unknown, []runner.HalfResult{*h}
			case tr.Name == "never turned on":
				tr.Result, pr.Result, pr.Halves = runner.Unknown, runner.Unknown, nil
				pr.Cause, pr.Reason = suite.CauseRouteNotEnabled, "exit-1 is an exit node, and tofu/ doesn't turn on 0.0.0.0/0 for it, so nobody reaches the internet through it"
			case tr.Name == "Carol stays in on the alternate port": // nobody may
				pr.Halves[0].Control = &runner.Control{From: "exit-1", Alive: true, OnLAN: true}
			default:
				pr.Halves[0].Control = &runner.Control{From: "laptop", Alive: true}
			}
		}
	}
	for name, r := range map[string]*runner.Run{"run.json": run, "old.json": &old} {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
			t.Fatal(err)
		}
	}
	// A page's run stays on until the script writes "fail", and the lab goes, as down
	// takes it, once it writes "gone".
	wait := func(ctx context.Context, file string) error {
		for {
			if _, err := os.Stat(filepath.Join(dir, file)); err == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	held := func(ctx context.Context, _ RunRequest, progress func(done, total int)) (*RunResult, error) {
		progress(0, len(planned))
		if err := wait(ctx, "fail"); err != nil {
			return nil, err
		}
		return nil, errors.New("the lab went away (synthetic)")
	}
	v := NewView(p)
	v.WithSuite(planned, nil)
	v.Profiles = []Profile{{Name: "default", Engine: "headscale", Runnable: true}}
	s, err := Start(Options{View: v, Results: filepath.Join(dir, "results.json"), Run: held})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	go func() {
		if wait(t.Context(), "gone") == nil {
			_ = s.Close()
		}
	}()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	others, err := json.Marshal(otherStates(t))
	if err != nil {
		t.Fatal(err)
	}
	inBrowser(t, "internet.py", dir, link, string(others))
}

// otherStates serves the same project's page in each other state of its exit nodes, and on
// the engine that builds none. Each is a name, the page's link, the words under the
// box's name and who its label says it's behind, or "" for no box.
func otherStates(t *testing.T) (out [][4]string) {
	const exit1 = "the exit node exit-1"
	on := `exit-1 = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }`
	off := `exit-1 = { tags = ["tag:exit"] }`
	spare := "  exit-1: { os: linux, exit_node: true }\n"
	for _, c := range []struct {
		name, engine, lab, tofu, under, behind string
	}{
		{"none", headscale.Name, "  exit-1: { os: linux }\n", off, "", ""},
		{"off", headscale.Name, spare, off, "behind exit-1", "behind " + exit1},
		{"two on", headscale.Name, spare + "  exit-2: { os: linux, exit_node: true }\n", on + "\n  exit-2 = { tags = [\"tag:exit\"], routes = [\"0.0.0.0/0\", \"::/0\"] }", "2 exit nodes", "behind the exit nodes exit-1 and exit-2"},
		{"Tailscale", tailscale.Name, spare, on, "behind exit-1", "behind " + exit1},
	} {
		dir := t.TempDir()
		for file, text := range internetProject {
			if text = strings.Replace(strings.Replace(text, spare, c.lab, 1), on, c.tofu, 1); c.behind == "" && strings.HasPrefix(file, "tests") {
				continue // no test may name the internet then
			}
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p, err := project.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		var e engine.Engine = headscale.New(headscale.Config{})
		if c.engine == tailscale.Name {
			e = tailscale.New(tailscale.Config{})
		}
		low, err := e.Lower(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		tests, err := suite.ReadDir(p.Dir)
		if err != nil {
			t.Fatal(err)
		}
		planned, err := suite.Build(p, tests, e.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		v := NewView(p)
		v.WithSuite(planned, nil)
		s, err := Start(Options{View: v, Results: filepath.Join(dir, "results.json")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		link, _, err := s.NewLink()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, [4]string{c.name, link, c.under, c.behind})
	}
	return out
}
