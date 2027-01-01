package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// officeProject is a synthetic project with two LANs behind two routers, whose
// tofu/ has this build's module, or another.
func officeProject(t *testing.T, module []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "internal", "suite", "testdata", "office"))); err != nil {
		t.Fatal(err)
	}
	if module == nil {
		module = tofu.Current().Module
	}
	if err := os.WriteFile(filepath.Join(dir, "tofu", tofu.ModuleFile), module, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A project whose module is an older release's, and whose values have routes,
// can't come up until it's upgraded. That keeps the routes.
func TestUpgradeKeepsRoutes(t *testing.T) {
	old, err := os.ReadFile(filepath.Join("..", "..", "internal", "tofu", "shipped", "v0.2.1", tofu.ModuleFile))
	if err != nil {
		t.Fatal(err)
	}
	dir := officeProject(t, old)
	values := filepath.Join(dir, "tofu", tofu.ValuesFile)
	before, err := os.ReadFile(values)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "up", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it") {
		t.Errorf("up with an old module and routes: exit %d, %q", code, errOut)
	}
	code, out, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir)
	if code != 0 || !strings.Contains(out, "Replacing the module from release v0.2.1") {
		t.Fatalf("upgrade: exit %d, %q %q", code, out, errOut)
	}
	if after, err := os.ReadFile(values); err != nil || !bytes.Equal(after, before) {
		t.Errorf("upgrade changed the values: %v\n%s", err, after)
	}
	if problems := tofu.CheckProject(filepath.Join(dir, "tofu")); len(problems) > 0 {
		t.Errorf("still refused: %q", problems)
	}
	if code, out, errOut := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir()); code != 0 || !strings.Contains(out, "(5 devices, 2 tagged, 2 with routes)") {
		t.Errorf("export: exit %d, %q %q", code, out, errOut)
	}
}

// What lab.yaml may not use is what the engines do use.
func TestNamesAndAddressesTheLabKeeps(t *testing.T) {
	if project.MarkerAddress+"/32" != engine.MarkerSource || project.ControlName != headscale.ControlName {
		t.Errorf("project has %s and %s; the engines use %s and %s", project.MarkerAddress, project.ControlName, engine.MarkerSource, headscale.ControlName)
	}
}

const (
	notInTheMatrix = "Machines behind routers aren't in the matrix or the baseline yet (#173)"
	onlyYourTests  = notInTheMatrix + ". Only your tests check the paths to them."
	notCompared    = "Paths to machines behind routers aren't compared yet (#173), so a change that opens or closes one isn't seen here."
	noSuchRoute    = "tofu/tailnet.auto.tfvars turns on 10.99.0.0/24 for server, and lab.yaml doesn't say that it advertises exactly that range"
)

// Every command that reads a project with a LAN says what it leaves out, and
// what of its routes doesn't fit together.
func TestCommandsWarnOfLANsAndRoutes(t *testing.T) {
	dir := officeProject(t, nil)
	rewrite(t, filepath.Join(dir, "tofu", tofu.ValuesFile), `server        = { tags = ["tag:prod"] }`, `server        = { tags = ["tag:prod"], routes = ["10.99.0.0/24"] }`)
	var planned []suite.Planned
	sr, err := runSuite(t.Context(), dir, suite.Options{}, func(_ context.Context, _ string, _ *project.Project, _ suite.Options, _ engine.Lowering, p []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
		planned = p
		return &runner.Run{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sr.Run.Warnings, "\n"); !strings.Contains(got, onlyYourTests) || !strings.Contains(got, noSuchRoute) {
		t.Errorf("test warns:\n%s", got)
	}
	// headscale's lab has the LAN, so its tests run.
	toLAN := 0
	for _, pt := range planned {
		for _, pp := range pt.Pairs {
			if len(pp.Needs.Refused) > 0 {
				t.Errorf("%s: %+v", pt.Name, pp)
			}
			if pp.Through != nil {
				toLAN++
			}
		}
	}
	if len(planned) != 5 || toLAN != 6 {
		t.Errorf("%d tests, %d pairs to a machine, want 5 and 6", len(planned), toLAN)
	}

	// A build with the node agent in it would start a lab and hold it. The
	// Tailscale engine stops before that when it has no credentials.
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	if code, _, errOut := runCmd(t, "up", "--dir", dir, "--engine", "tailscale"); code != exitCouldNotRun || !strings.Contains(errOut, "tailsuite: warning: "+onlyYourTests+"\n") || !strings.Contains(errOut, noSuchRoute) {
		t.Errorf("up: exit %d, and says:\n%s", code, errOut)
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir()); code != 0 || !strings.Contains(errOut, noSuchRoute) || strings.Contains(errOut, notInTheMatrix) {
		t.Errorf("export: exit %d, and says:\n%s", code, errOut)
	}
}

// A route approver that's mistyped stops no lab: headscale's copy has none, and the
// Tailscale engine defines the tags its lab needs. So every command that reads the
// project says it, on both engines and wherever a warning shows, and no result
// changes.
func TestCommandsWarnOfApprovers(t *testing.T) {
	const (
		noTag   = "policy.hujson, line 6: autoApprovers.routes has tag:typo for 10.0.0.0/8, and tagOwners doesn't define that tag, so no device can have it. Define it there, or fix its spelling"
		noRange = "policy.hujson, line 6: autoApprovers.routes has office, which isn't an address range. Write one, such as 10.20.0.0/24"
	)
	fine, dir := officeProject(t, nil), officeProject(t, nil)
	mistype := func(dir string) {
		rewrite(t, filepath.Join(dir, project.PolicyFile), `{ "10.0.0.0/8": ["tag:router"] }`, `{ "10.0.0.0/8": ["tag:typo"], "office": ["tag:router"] }`)
	}
	mistype(dir)
	for _, name := range []string{headscale.Name, tailscale.Name} {
		run := func(dir string) (*runner.Run, []suite.Planned) {
			var planned []suite.Planned
			sr, err := runSuite(t.Context(), dir, suite.Options{Engine: name}, func(_ context.Context, _ string, _ *project.Project, _ suite.Options, _ engine.Lowering, p []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
				planned = p
				return &runner.Run{}, nil
			})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return sr.Run, planned
		}
		good, before := run(fine)
		if strings.Contains(strings.Join(good.Warnings, "\n"), "autoApprovers") {
			t.Errorf("%s warns of an approver that's fine: %q", name, good.Warnings)
		}
		bad, after := run(dir)
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: the tests changed:\n%+v\n%+v", name, before, after)
		}
		for what, write := range map[string]func(io.Writer, *runner.Run) error{"the terminal": runner.WriteText, "the JSON": runner.WriteJSON, "a job's page": runner.WriteMarkdown} {
			var out bytes.Buffer
			if err := write(&out, bad); err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{noTag, noRange} {
				if strings.Count(html.UnescapeString(out.String()), w) != 1 {
					t.Errorf("%s, on %s, hasn't %q once:\n%s", what, name, w, out.String())
				}
			}
		}
	}

	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	base := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(fine)); err != nil {
			t.Fatal(err)
		}
	}, nil)
	mistype(base)
	f := &fakeLabs{t: t}
	diffed, out, diffErr := f.diff(t.Context(), base, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("diff: exit %d, %v\n%s\n%s", diffed, err, out, diffErr)
	}
	_, _, upErr := runCmd(t, "up", "--dir", dir, "--engine", tailscale.Name)
	exported, _, exportErr := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir())
	if diffed != 0 || exported != 0 {
		t.Errorf("diff exit %d, export exit %d", diffed, exported)
	}
	for _, w := range []string{noTag, noRange} {
		if !slices.Contains(d.Warnings, "this version: "+w) || strings.Contains(strings.Join(d.Warnings, "\n"), "HEAD") {
			t.Errorf("diff's JSON warns %q, want %q of this version alone", d.Warnings, w)
		}
		for what, said := range map[string]string{"up": upErr, "export": exportErr, "diff": diffErr} {
			if strings.Count(said, w+"\n") != 1 {
				t.Errorf("%s hasn't %q once:\n%s", what, w, said)
			}
		}
	}
}

// On Tailscale a lab has an exit node as an ordinary device, and only the warnings say
// so: no test of this project names the internet. So test, up and diff each say it, with
// the issue that builds it there. On headscale it's what the matrix leaves out.
func TestCommandsWarnOfExitNodes(t *testing.T) {
	const (
		left       = "The internet, behind an exit node, isn't in the matrix or the baseline yet (#173)."
		asOrdinary = "This engine's lab has office-router as an ordinary device, and not as an exit node. Every path to the internet is REFUSED, since the engine can't build one yet (#249). " + left
		unseen     = "Paths to the internet, behind an exit node, aren't compared yet (#173), so a change that opens or closes one isn't seen here."
	)
	withExit := func(dir string) {
		rewrite(t, filepath.Join(dir, project.LabFile), "routes: [10.20.0.0/24]", "exit_node: true, routes: [10.20.0.0/24]")
		rewrite(t, filepath.Join(dir, "tofu", tofu.ValuesFile), `routes = ["10.20.0.0/24"]`, `routes = ["10.20.0.0/24", "0.0.0.0/0", "::/0"]`)
	}
	plain, dir := officeProject(t, nil), officeProject(t, nil)
	withExit(dir)
	for name, says := range map[string]string{headscale.Name: left + " Only your tests check the paths to it.", tailscale.Name: asOrdinary} {
		for at, want := range map[string]int{plain: 0, dir: 1} {
			sr, err := runSuite(t.Context(), at, suite.Options{Engine: name}, func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
				return &runner.Run{}, nil
			})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			said := strings.Join(sr.Run.Warnings, "\n")
			if strings.Count(said, says) != want || strings.Count(said, "exit node") != strings.Count(says, "exit node")*want {
				t.Errorf("%s: test warns, want it %d times:\n%s", name, want, said)
			}
		}
	}

	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	if _, _, errOut := runCmd(t, "up", "--dir", dir, "--engine", tailscale.Name); strings.Count(errOut, "tailsuite: warning: "+asOrdinary+"\n") != 1 {
		t.Errorf("up says:\n%s", errOut)
	}
	base := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(plain)); err != nil {
			t.Fatal(err)
		}
	}, nil)
	withExit(base)
	f := &fakeLabs{t: t} // on headscale, whose lab now has the exit node, and the base's none
	code, out, errOut := f.diff(t.Context(), base, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 || !slices.Contains(d.Warnings, unseen) || strings.Count(errOut, "tailsuite: warning: "+unseen+"\n") != 1 {
		t.Errorf("diff: exit %d, %v, warns %q\n%s", code, err, d.Warnings, errOut)
	}
}

type gatewayGap string

func (g gatewayGap) HostGatewayWarning() string { return string(g) }

// 0042's warning is about the lab's internal networks, and a lab with an IPv4 LAN
// has none (0068). One whose only LAN is IPv6 has: that LAN isn't built.
func TestGatewayWarning(t *testing.T) {
	const gap = gatewayGap("nodes can reach the host gateway")
	lan := func(r string) model.LAN { return model.LAN{Name: r, Range: netip.MustParsePrefix(r)} }
	four, six := lan("10.20.0.0/24"), lan("fd00:20::/64")
	for name, c := range map[string]struct {
		lans []model.LAN
		says bool
	}{
		"no LAN": {nil, true}, "an IPv6 one": {[]model.LAN{six}, true}, "an IPv4 one": {[]model.LAN{four}, false}, "both": {[]model.LAN{six, four}, false},
	} {
		want := ""
		if c.says {
			want = string(gap)
		}
		if got := gatewayWarning(gap, engine.LabPlan{LANs: c.lans}); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		if got := gatewayWarning(gatewayGap(""), engine.LabPlan{LANs: c.lans}); got != "" {
			t.Errorf("%s, on a Docker without the gap: %q", name, got)
		}
	}
}

// A diff that can't see who reaches a LAN says so to whoever runs it, and in
// its JSON. Its title would otherwise read as no change.
func TestDiffWarnsThatLANsArentCompared(t *testing.T) {
	dir := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(officeProject(t, nil))); err != nil {
			t.Fatal(err)
		}
	}, nil)
	// Everyone reaches the printer now.
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"src": ["group:office"], "dst": ["10.20.0.0/24"]`, `"src": ["*"], "dst": ["10.20.0.0/24"]`)
	f := &fakeLabs{t: t}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 {
		t.Fatalf("exit %d, %v\n%s\n%s", code, err, out, errOut)
	}
	if strings.Count(errOut, "tailsuite: warning: "+notCompared+"\n") != 1 || len(d.Warnings) != 1 || d.Warnings[0] != notCompared {
		t.Errorf("warnings %q\n%s", d.Warnings, errOut)
	}
	if d.Title != "None of the 4 paths checked between devices opens, 0 close, 4 unchanged" {
		t.Errorf("title %q", d.Title)
	}
}

// noRoutes is an engine that refuses subnet routes.
type noRoutes struct{ engine.Engine }

func (noRoutes) Capabilities() engine.Capabilities { return nil }

// An engine that can't build a LAN gets a plan without one, and so without a
// route. Its lab is the one it had before there were LANs.
func TestPlanForLeavesLANsOut(t *testing.T) {
	p, err := project.Load(officeProject(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	on, err := planFor(headscale.New(headscale.Config{}), p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	off, err := planFor(noRoutes{}, p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if len(on.LANs) != 2 || !on.HasRoutes() || !buildsLANs(on) {
		t.Errorf("headscale: %+v", on)
	}
	if len(off.LANs) != 0 || off.HasRoutes() || buildsLANs(off) || len(off.Devices) != len(on.Devices) {
		t.Errorf("an engine without routes: %+v", off)
	}
	if !on.HasRoutes() {
		t.Error("leaving them out of one plan changed the other")
	}
}

// Both versions' ranges are checked before the first lab, so a diff never stops
// half way. A clash is exit 3, with Docker's words, and no lab was started.
func TestDiffChecksRangesFirst(t *testing.T) {
	dir := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(officeProject(t, nil))); err != nil {
			t.Fatal(err)
		}
	}, nil)
	rewrite(t, filepath.Join(dir, project.LabFile), "range: 10.30.4.0/24", "range: 10.30.0.0/21")
	var asked []string
	clash := &docker.RangeError{Clashes: []docker.Clash{{LAN: "depot", Reason: "a synthetic clash."}}, Before: true}
	var out, errOut bytes.Buffer
	code := diffWith(t.Context(), []string{"--dir", dir, "--base", "HEAD"}, &out, &errOut, func(_ context.Context, plans ...engine.LabPlan) error {
		for _, p := range plans {
			for _, l := range p.LANs {
				asked = append(asked, l.Name+" "+l.Range.String())
			}
		}
		return clash
	}, func(context.Context, diffVersion, io.Writer) (*runner.Run, error) {
		t.Error("a lab was started")
		return nil, errors.New("no lab")
	})
	if want := []string{"depot 10.30.4.0/24", "office 10.20.0.0/24", "depot 10.30.0.0/21", "office 10.20.0.0/24"}; !slices.Equal(asked, want) {
		t.Errorf("asked about %q, want %q", asked, want)
	}
	if code != exitCouldNotRun || !strings.Contains(errOut.String(), "lan depot: a synthetic clash. Nothing was created.") || out.Len() != 0 {
		t.Errorf("exit %d, and says\n%s%s", code, out.String(), errOut.String())
	}
}
