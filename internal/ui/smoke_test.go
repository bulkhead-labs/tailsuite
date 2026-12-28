//go:build ui

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// playwrightImage runs the smoke test: Playwright 1.55.0's browsers,
// pinned by digest (published 2025-08-28). The Python package itself is
// installed from testdata/requirements.txt, pinned by hash.
const playwrightImage = "mcr.microsoft.com/playwright/python:v1.55.0-noble@sha256:640d578aae63cfb632461d1b0aecb01414e4e020864ac3dd45a868dc0eff3078"

// The Playwright smoke test (#11), on the host network so the browser
// reaches the UI on 127.0.0.1. It needs Docker on Linux:
//
//	go test -tags ui ./internal/ui/
func TestSmoke(t *testing.T) {
	p, err := project.Load("../suite/testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	// Plan the suite locally, with headscale's capabilities: no Docker.
	e := headscale.New(headscale.Config{})
	low, err := e.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := low.Err(); err != nil {
		t.Fatal(err)
	}
	// The reverse test makes the map have a cycle (server → laptop beside
	// laptop → server), so the layout has to handle one.
	d := p.Lab.Devices["laptop"]
	d.Listen = append(d.Listen, project.Listen{Proto: "tcp", Port: 443}, project.Listen{Proto: "udp", Port: 443})
	p.Lab.Devices["laptop"] = d
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, suite.Test{
		Name: "the server can't reach the laptop on TCP 443", From: "server", To: "laptop",
		Port: 443, Expect: suite.Deny, Source: suite.SourceTests, Where: "tests/startup.yaml:32",
		Comment: "The laptop's admin port is for Alice only.", Protocols: []string{"tcp"}, Probe: "tcp",
	}, suite.Test{
		Name: "the server can't reach the laptop on UDP 443", From: "server", To: "laptop",
		Port: 443, Expect: suite.Deny, Source: suite.SourceTests, Where: "tests/startup.yaml:39",
		Protocols: []string{"udp"}, Probe: "udp",
	}, suite.Test{
		Name: "laptops can't ping the database", From: "laptop", To: "db",
		Expect: suite.Deny, Source: suite.SourceTests, Where: "tests/startup.yaml:46",
		Protocols: []string{"icmp"}, Probe: "icmp",
	})
	tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
	planned, err := suite.Build(p, tests, e.Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(p)
	v.WithSuite(planned, nil)
	v.Profiles = []Profile{
		{Name: "default", Engine: "headscale", Runnable: true},
		{Name: "pr", Engine: "headscale", Runnable: true},
		{Name: "nightly", Engine: "tailscale", Runnable: false},
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the browser container writes the results file as another user
		t.Fatal(err)
	}
	resultsPath := filepath.Join(dir, "results.json")
	ctl := filepath.Join(dir, "ctl")
	if err := os.MkdirAll(ctl, 0o777); err != nil { //nolint:gosec // G301: the browser container writes control files as another user
		t.Fatal(err)
	}
	if err := os.Chmod(ctl, 0o777); err != nil { //nolint:gosec // G302: as above
		t.Fatal(err)
	}
	// fakeRun holds each page run until the script writes ctl/<n>.release:
	// "ok" copies ctl/next-results.json into results.json; "error:…" fails.
	// Stop cancels the context.
	var runs atomic.Int32
	fakeRun := func(ctx context.Context, _ RunRequest, progress func(done, total int)) (*RunResult, error) {
		n := runs.Add(1)
		progress(0, 7)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
		progress(3, 7)
		release := filepath.Join(ctl, fmt.Sprintf("%d.release", n))
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-tick.C:
			}
			b, err := os.ReadFile(release) //nolint:gosec // G304: the script's own control file in this test's temp dir
			if err != nil {
				continue
			}
			action := strings.TrimSpace(string(b))
			switch {
			case action == "ok":
				next, err := os.ReadFile(filepath.Join(ctl, "next-results.json")) //nolint:gosec // G304: as above
				if err != nil {
					return nil, err
				}
				f, err := os.CreateTemp(dir, "results-*.tmp")
				if err != nil {
					return nil, err
				}
				tmp := f.Name()
				if _, err := f.Write(next); err != nil {
					_ = f.Close()
					_ = os.Remove(tmp)
					return nil, err
				}
				if err := f.Close(); err != nil {
					_ = os.Remove(tmp)
					return nil, err
				}
				if err := os.Rename(tmp, resultsPath); err != nil {
					_ = os.Remove(tmp)
					return nil, err
				}
				return nil, nil
			case strings.HasPrefix(action, "error:"):
				return nil, errors.New(strings.TrimPrefix(action, "error:"))
			}
		}
	}
	s, err := Start(Options{View: v, Results: resultsPath, Run: fakeRun})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	link2, traded2, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	// A second server whose page has no runnable profile: Run and every
	// "Run this test" stay disabled.
	vNoProfile := v
	vNoProfile.Profiles = []Profile{{Name: "nightly", Engine: "tailscale", Runnable: false}}
	s2, err := Start(Options{View: vNoProfile, Results: resultsPath, Run: fakeRun})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	link3, _, err := s2.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	inBrowser(t, "smoke.py", dir, link, link2, link3, "/out/results.json")
	select {
	case <-traded2:
	default:
		t.Error("the pasted link's traded channel didn't close")
	}
}

// inBrowser runs one of testdata's scripts in the pinned Playwright image,
// with dir as /out. The script gets args, then the screenshots folder or "".
func inBrowser(t *testing.T, script, dir string, args ...string) {
	t.Helper()
	testdata, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	// TAILSUITE_SMOKE_SHOTS names a folder for screenshots, to look at
	// the page by hand.
	shots := ""
	if d := os.Getenv("TAILSUITE_SMOKE_SHOTS"); d != "" {
		shots = "/shots"
		if err := os.MkdirAll(d, 0o777); err != nil { //nolint:gosec // G301: the browser container writes into it as another user
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o777); err != nil { //nolint:gosec // G302: as above
			t.Fatal(err)
		}
	}
	run := []string{"run", "--rm", "--network", "host", "--memory", "1g", "--memory-swap", "1g",
		"--name", fmt.Sprintf("tailsuite-ui-smoke-%d-%s", os.Getpid(), filepath.Base(dir)),
		"-v", testdata + ":/smoke:ro", "-v", dir + ":/out"}
	if shots != "" {
		run = append(run, "-v", os.Getenv("TAILSUITE_SMOKE_SHOTS")+":/shots")
	}
	run = append(run, playwrightImage, "sh", "-c",
		`pip install -q --break-system-packages --require-hashes --no-deps -r /smoke/requirements.txt && exec python3 "/smoke/$0" "$@"`, script)
	cmd := exec.Command("docker", append(append(run, args...), shots)...) //nolint:gosec,noctx // G204: fixed arguments and this test's own paths
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}
