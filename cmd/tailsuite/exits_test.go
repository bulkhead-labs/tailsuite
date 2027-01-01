package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// exitProject is a synthetic project with the exit node exit-1, on in tofu/. Alice may
// use it, and Carol may not. spare could be another one.
func exitProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for file, text := range map[string]string{
		project.LabFile: `# Synthetic.
version: 1
users:
  alice@example.com: { roles: [admin] }
  carol@example.com: { roles: [member] }
devices:
  laptop: { user: alice@example.com }
  desk: { user: carol@example.com }
  exit-1: { os: linux, exit_node: true }
  spare: { os: linux, listen: [{ tcp: 443 }] }
`,
		project.PolicyFile: `// Synthetic.
{
	"tagOwners": {"tag:exit": ["autogroup:admin"]},
	"autoApprovers": {"exitNode": ["tag:exit"]},
	"grants": [
		{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["443"]},
	],
}`,
		project.TFVarsFile: `devices = {
  exit-1 = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }
  spare  = { tags = ["tag:exit"] }
}
`,
		filepath.Join("tests", "internet.yaml"): `version: 1
tests:
  - { name: Alice gets out over TCP, from: alice@example.com, to: internet, port: 443, expect: allow }
  - { name: Alice gets out over UDP, from: alice@example.com, to: internet, port: 443, probe: udp, expect: allow }
  - { name: Alice can ping the internet, from: alice@example.com, to: internet, probe: icmp, expect: allow }
  - { name: Carol stays in over TCP, from: carol@example.com, to: autogroup:internet, port: 443, expect: deny }
  - { name: Carol stays in over UDP, from: carol@example.com, to: internet, port: 443, probe: udp, expect: deny }
  - { name: Carol can't ping the internet, from: carol@example.com, to: internet, probe: icmp, expect: deny }
  - { name: Nobody gets out on another port, from: "*", to: internet, port: 8443, expect: deny }
`,
		filepath.Join("tofu", tofu.ModuleFile): string(tofu.Current().Module),
	} {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The two lines of tofu/ that turn an exit node on, and what makes spare one.
const (
	exitOn, exitOff   = `exit-1 = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }`, `exit-1 = { tags = ["tag:exit"], routes = [] }`
	spareOff, spareOn = `spare  = { tags = ["tag:exit"] }`, `spare  = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }`
	plainSpare        = "spare: { os: linux, "
	exitSpare         = "spare: { os: linux, exit_node: true, "
)

// headscale's lab has the exit node that's on or, when none is, the first, and nothing
// else has one: not Tailscale's, whose paths are REFUSED, and not one with two that are on.
func TestPlanForAnExitNode(t *testing.T) {
	for name, c := range map[string]struct {
		change func(dir string)
		engine engine.Engine
		want   string
		on     bool
	}{
		"on":        {func(string) {}, headscale.New(headscale.Config{}), "exit-1", true},
		"Tailscale": {func(string) {}, tailscale.New(tailscale.Config{}), "", false},
		"off":       {func(dir string) { rewrite(t, filepath.Join(dir, project.TFVarsFile), exitOn, exitOff) }, headscale.New(headscale.Config{}), "exit-1", false},
		"the second is on": {func(dir string) {
			rewrite(t, filepath.Join(dir, project.LabFile), plainSpare, exitSpare)
			rewrite(t, filepath.Join(dir, project.TFVarsFile), exitOn, exitOff)
			rewrite(t, filepath.Join(dir, project.TFVarsFile), spareOff, spareOn)
		}, headscale.New(headscale.Config{}), "spare", true},
		"both are on": {func(dir string) {
			rewrite(t, filepath.Join(dir, project.LabFile), plainSpare, exitSpare)
			rewrite(t, filepath.Join(dir, project.TFVarsFile), spareOff, spareOn)
		}, headscale.New(headscale.Config{}), "", false},
		"none": {func(dir string) { rewrite(t, filepath.Join(dir, project.LabFile), ", exit_node: true", "") }, headscale.New(headscale.Config{}), "", false},
	} {
		dir := exitProject(t)
		c.change(dir)
		if name == "none" { // no test may name the internet then
			if err := os.RemoveAll(filepath.Join(dir, "tests")); err != nil {
				t.Fatal(err)
			}
		}
		p, err := readProject(dir)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planFor(c.engine, p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if plan.Internet != nil {
			got = plan.Internet.Router
			if !slices.ContainsFunc(engine.StandInRanges(), func(r netip.Prefix) bool { return r.Overlaps(plan.Internet.Range) }) {
				t.Errorf("%s: the stand-in is on %s", name, plan.Internet.Range)
			}
		}
		if got != c.want || plan.ExitNodeOn() != c.on || buildsLANs(plan) != (c.want != "") || len(plan.Devices) != 4 {
			t.Errorf("%s: the exit node %q, on: %v, want %q, %v", name, got, plan.ExitNodeOn(), c.want, c.on)
		}
		// The exit node that the lab has is the one that the tests' paths go by.
		const refusal = "exit-1 and spare are each on as an exit node, and nothing says which one a device uses. So the lab has them as ordinary devices, and every path to the internet is REFUSED."
		if said := slices.Contains(projectWarnings(p, c.engine), refusal); said != (name == "both are on") {
			t.Errorf("%s: it warns of two: %v", name, said)
		}
		if name == "none" {
			continue
		}
		low, err := c.engine.Lower(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		planned, err := buildSuite(p, c.engine.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range planned {
			for _, pp := range pt.Pairs {
				if refused := len(pp.Needs.Refused) > 0; refused != (got == "") || !refused && pp.Through.Router != got {
					t.Errorf("%s: %s by %+v, refused for %q", name, pt.Name, pp.Through, pp.Needs.Refused)
				}
			}
		}
	}
}

// A project whose own ranges leave no block for the stand-in has no lab, and is told so
// before Docker is asked anything.
func TestNoBlockForTheStandIn(t *testing.T) {
	dir := exitProject(t)
	rewrite(t, filepath.Join(dir, project.LabFile), plainSpare, "spare: { os: linux, routes: [198.51.100.0/24, 203.0.113.0/24], ")
	p, err := readProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planFor(headscale.New(headscale.Config{}), p.Tailnet); err == nil || !strings.Contains(err.Error(), "the lab needs a free /28") {
		t.Errorf("planFor: %v", err)
	}
	if _, err := planFor(tailscale.New(tailscale.Config{}), p.Tailnet); err != nil {
		t.Errorf("an engine without exit nodes needs none: %v", err)
	}
}

// A later command runs on the stand-in that the lab came up with, or not at all. It
// stops before Docker is asked anything.
func TestUpsLabWithAnotherExitNode(t *testing.T) {
	dir := exitProject(t)
	p, o, err := load(dir, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planFor(headscale.New(headscale.Config{}), p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := projectDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// As up writes it, and as a later command reads it.
	at, err := engine.StandInAt("exit-1", netip.MustParsePrefix("203.0.113.16/28"))
	if err != nil {
		t.Fatal(err)
	}
	up := plan
	up.Internet = &at
	if err := writeState(dir, labState{Run: "0123abcd", Dir: abs, Engine: "headscale", Devices: up.Devices, Internet: internetOf(up)}); err != nil {
		t.Fatal(err)
	}
	st, ok, err := readState(dir)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got, err := onItsBlock(plan, st.Internet); err != nil || got.Internet.Range != at.Range || plan.Internet.Range == at.Range {
		t.Errorf("on the lab's block: %+v, %v", got.Internet, err)
	}
	bare := plan
	bare.Internet = nil
	for name, c := range map[string]struct {
		internet string // what the state file has
		now      engine.LabPlan
		want     string
	}{
		"a state from before there were exit nodes": {`null`, plan, "was started with no exit node, and the project has the exit node exit-1 now"},
		"no exit node any more":                     {`{"exit_node": "exit-1", "range": "203.0.113.16/28"}`, bare, "was started with the exit node exit-1, and the project has no exit node now"},
		"another exit node":                         {`{"exit_node": "spare", "range": "203.0.113.16/28"}`, plan, "was started with the exit node spare, and the project has the exit node exit-1 now"},
		"a real block":                              {`{"exit_node": "exit-1", "range": "8.8.8.0/28"}`, plan, "has a state that can't be right: the lab's stand-in for the internet can't be on 8.8.8.0/28"},
		"no block":                                  {`{"exit_node": "exit-1"}`, plan, "has a state that can't be right"},
	} {
		now := st
		now.Internet = nil
		if err := json.Unmarshal([]byte(c.internet), &now.Internet); err != nil {
			t.Fatal(err)
		}
		_, err := onUpsLab(context.Background(), dir, now, c.now, engine.Lowering{}, nil, runner.Config{Options: o})
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "tailsuite down, then tailsuite up") {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// standInLab is a lab with the stand-in behind exit-1, and nothing else to say.
type standInLab struct{ engine.InternetLab }

func (standInLab) Machines() []engine.LANNode {
	return []engine.LANNode{{Name: "printer", IPv4: netip.MustParseAddr("10.20.0.15"), LAN: "office", Router: "exit-1"}}
}

func (standInLab) Internet() (engine.LANNode, bool) {
	return engine.LANNode{Name: model.Internet, IPv4: netip.MustParseAddr("203.0.113.2"), Router: "exit-1"}, true
}

// What up says is behind a device comes from the lab, and whether the exit node is on
// from tofu/.
func TestUpSaysWhatsBehindADevice(t *testing.T) {
	const printer, internet = "    printer        10.20.0.15, on the LAN office behind it\n", "    internet       203.0.113.2, the lab's stand-in for the internet\n"
	plan := func(on ...netip.Prefix) engine.LabPlan {
		return engine.LabPlan{Internet: &engine.LAN{Router: "exit-1"}, Devices: []engine.PlanDevice{{Name: "exit-1", Routes: model.Routes{Enabled: on}}}}
	}
	if got := behind(standInLab{}, plan(model.ExitRoute), "exit-1"); got != printer+internet {
		t.Errorf("on:\n%s", got)
	}
	if got := behind(standInLab{}, plan(), "exit-1"); got != printer+internet+"                   Nobody reaches it: tofu/ doesn't turn on 0.0.0.0/0 for exit-1\n" {
		t.Errorf("off:\n%s", got)
	}
	if got := behind(standInLab{}, plan(model.ExitRoute), "laptop"); got != "" {
		t.Errorf("behind laptop:\n%s", got)
	}
}
