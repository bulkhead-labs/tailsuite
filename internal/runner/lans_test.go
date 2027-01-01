package runner

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

var behindRouter = &suite.Through{Router: "office-router", LAN: "office", Route: "10.20.0.0/24"}

// A pair to a machine says which router is in front of it, in the JSON and in
// the terminal, and is REFUSED or UNKNOWN before any traffic.
func TestAPairToAMachine(t *testing.T) {
	r := &runner{}
	pt := suite.Planned{Test: suite.Test{Port: 9100, Expect: suite.Deny, Protocols: []string{"tcp"}}}
	pair := suite.Pair{From: "laptop", To: "printer"}
	missing := suite.Needs{Refused: []string{"headscale refuses subnet-routes: printer is behind the subnet router office-router"},
		Refusals: []suite.Refusal{{Engine: "headscale", Capability: "subnet-routes"}}}

	refused := r.pair(t.Context(), pt, suite.PlannedPair{Pair: pair, Through: behindRouter, Needs: missing, NoRoute: "x"})
	if refused.Result != Refused || refused.Cause != suite.CauseEngine || refused.Reason != missing.Refused[0] {
		t.Errorf("with an engine that can't build it: %+v", refused)
	}
	off := r.pair(t.Context(), pt, suite.PlannedPair{Pair: pair, Through: &suite.Through{Router: "office-router", LAN: "office"}, NoRoute: "office-router's route is off"})
	if off.Result != Unknown || off.Cause != suite.CauseRouteNotEnabled || off.Reason != "office-router's route is off" || len(off.Halves) != 0 {
		t.Errorf("with the route off: %+v", off)
	}

	// On an engine that builds LANs, a machine that "*" took in and that doesn't
	// listen is UNKNOWN: silence there would look like a deny.
	silent := r.pair(t.Context(), pt, suite.PlannedPair{Pair: pair, Through: behindRouter, NoListener: []string{"tcp"}})
	if silent.Result != Unknown || len(silent.Halves) != 1 || silent.Halves[0].Cause != "no-listener" ||
		silent.Halves[0].Reason != "nothing listens on printer TCP 9100 in the lab; add `{ tcp: 9100 }` to lans.office.hosts.printer.listen" {
		t.Errorf("with no listener: %+v", silent)
	}

	// Nor does one take a login, whether its route is on or not. It isn't tried.
	login := suite.Planned{Test: suite.Test{Port: 22, SSH: "root", Expect: suite.Deny, Protocols: []string{"tcp"}}}
	for _, noRoute := range []string{"", "office-router's route is off"} {
		p := r.pair(t.Context(), login, suite.PlannedPair{Pair: pair, Through: behindRouter, NoRoute: noRoute})
		if p.Result != Unknown || len(p.Halves) != 1 || p.Halves[0].Cause != suite.CauseNoSSHServer || p.Halves[0].Probe != "" || p.Halves[0].Outcome != nil ||
			p.Reason != "printer is behind office-router and runs no Tailscale, so it has no Tailscale SSH server to log in to" {
			t.Errorf("a login: %+v", p)
		}
	}
	if p := r.pair(t.Context(), login, suite.PlannedPair{Pair: pair, Through: behindRouter, Needs: missing}); p.Result != Refused || len(p.Halves) != 0 {
		t.Errorf("a login, with an engine that can't build it: %+v", p)
	}

	b, err := json.Marshal(refused)
	if err != nil || !strings.Contains(string(b), `"through":{"router":"office-router","lan":"office","route":"10.20.0.0/24"}`) {
		t.Errorf("%s, %v", b, err)
	}
	if b, _ := json.Marshal(PairResult{From: "laptop", To: "server"}); strings.Contains(string(b), "through") {
		t.Errorf("a pair of devices: %s", b)
	}
	if result, reason := combine([]PairResult{refused}); result != Refused || reason != "laptop → printer (behind office-router): "+missing.Refused[0] {
		t.Errorf("%s: %s", result, reason)
	}
	run := func(p PairResult) *Run { return &Run{Tests: []TestResult{{Name: "x", Pairs: []PairResult{p}}}} }
	if d := Compare(run(refused), run(refused)); len(d) != 0 {
		t.Errorf("a run differs from itself: %q", d)
	}
	other := refused
	other.Through = nil
	if d := Compare(run(refused), run(other)); len(d) != 1 || !strings.Contains(d[0], "through") {
		t.Errorf("another way there: %q", d)
	}
	// It's told of where a login was refused too, and of both at once.
	other.Halves = []HalfResult{{Saw: sawBlocked, StoppedAt: stoppedAtSSH}}
	if d := Compare(run(refused), run(other)); len(d) != 2 || !strings.Contains(d[0], "through") || !strings.Contains(d[1], `refused at: "" != "ssh"`) {
		t.Errorf("another way there, and refused there: %q", d)
	}
}

// The matrix has every path between devices, and with a LAN those aren't all
// the paths there are. No sentence that counts them may say so.
func TestSentencesWithALAN(t *testing.T) {
	cell := func(to string, port int, s CellState) CellResult {
		return CellResult{From: "laptop", To: to, Protocol: "tcp", Port: port, State: s}
	}
	open, closed, unknown := CellOpen, CellClosed, CellUnknown
	say := func(lans bool, cells ...CellResult) string {
		h := NewHeadline(&Matrix{Cells: cells, beyond: lans}, policy.AllowAll{State: policy.AllowAllNotFound}, false)
		return h.Title + " " + h.Detail
	}
	for _, c := range []struct {
		cells []CellResult
		says  string
	}{
		{nil, "No path between devices to check: that takes two devices, and one with a listen: entry or ssh: true in lab.yaml. "},
		// The printer listens on 22, and no device does.
		{[]CellResult{cell("server", 443, open), cell("db", 443, closed)}, "1 of the 2 paths checked between devices is open. 3 devices. No admin port is declared on a device in lab.yaml, so none was checked."},
		// One open path between devices, to an admin port.
		{[]CellResult{cell("server", 22, open), cell("db", 443, closed)}, "1 of the 2 paths checked between devices is open. 3 devices. The only open path between devices reaches an admin port (SSH, 22)."},
		{[]CellResult{cell("server", 22, open), cell("db", 22, open)}, "Both paths checked between devices are open. 3 devices. The 2 open paths between devices reach an admin port (SSH, 22)."},
		{[]CellResult{cell("server", 22, open), cell("db", 443, open)}, "Both paths checked between devices are open. 3 devices. 1 of the open paths between devices reaches an admin port (SSH, 22)."},
		{[]CellResult{cell("server", 22, open), cell("db", 22, unknown)}, "1 of 2 paths between devices is open, and 1 couldn't be proven. 3 devices. The one path between devices proven open reaches an admin port (SSH, 22). 1 more path between devices to an admin port couldn't be proven."},
		{[]CellResult{cell("server", 22, closed)}, "The only path checked between devices is closed. 2 devices. The only path between devices to an admin port (SSH, 22) is closed."},
		{[]CellResult{cell("server", 22, closed), cell("db", 22, closed)}, "Neither of the 2 paths checked between devices is open. 3 devices. Neither of the 2 paths between devices to an admin port (SSH, 22) is open."},
		{[]CellResult{cell("server", 22, unknown)}, "The only path between devices couldn't be proven open or closed. 2 devices. The only path between devices to an admin port (SSH, 22) couldn't be proven open or closed."},
	} {
		if got := say(true, c.cells...); got != c.says {
			t.Errorf("with a LAN:\n%s\nwant\n%s", got, c.says)
		}
		if got := say(false, c.cells...); strings.Contains(got, "between devices") || strings.Contains(got, "on a device") {
			t.Errorf("with no LAN: %s", got)
		}
	}
	// The same of the pack's check of admin ports, in each of its sentences.
	for _, s := range []PathSummary{{}, {Open: 1}, {Unknown: 1}, {Unknown: 1, Closed: 1}, {Open: 1, Expected: 1}, {Closed: 2}} {
		if with, without := adminTitle(s, between(true)), adminTitle(s, between(false)); !strings.Contains(with, " between devices") || strings.Replace(with, " between devices", "", 1) != without {
			t.Errorf("%+v: %q, and with no LAN %q", s, with, without)
		}
	}
	// And of the tables under it, in the terminal and on a CI job's page.
	for lans, want := range map[bool][2]string{true: {"Which device reaches which: 1 open", "Paths between devices: 1 open"}, false: {"What reaches what: 1 open", "Paths: 1 open"}} {
		m := &Matrix{Cells: []CellResult{cell("server", 443, open)}, beyond: lans}
		m.count()
		var page bytes.Buffer
		if err := WriteMarkdown(&page, &Run{Matrix: m}); err != nil || !strings.Contains(page.String(), "\n"+want[0]) || !strings.Contains(page.String(), "\n"+want[1]) {
			t.Errorf("LANs %v: %v\n%s", lans, err, page.String())
		}
	}
	builds := engine.Capabilities{{Capability: engine.SubnetRoutes, Support: engine.Native}}
	if w := LANWarnings(project.Lab{}, builds); len(w) != 0 {
		t.Errorf("with no LAN: %q", w)
	}
	for says, caps := range map[string]engine.Capabilities{"Only your tests check the paths to them.": builds, "a test of one is REFUSED, since this engine doesn't build a LAN.": nil} {
		if w := LANWarnings(withLAN(project.Lab{}), caps); len(w) != 1 || !strings.HasPrefix(w[0], "Machines behind routers aren't in the matrix or the baseline yet (#173)") || !strings.HasSuffix(w[0], says) {
			t.Errorf("with a LAN: %q, want %q", w, says)
		}
	}
}

// The same of an exit node, which the lab has as an ordinary device until the
// engine can build one: nothing else says so before a test names the internet.
func TestWarnsOfWhatExitNodesLeaveOut(t *testing.T) {
	refuses := func(note string) engine.Capabilities {
		return engine.Capabilities{{Capability: engine.ExitNodes, Support: engine.Refused, Note: note}}
	}
	builds := engine.Capabilities{{Capability: engine.ExitNodes, Support: engine.Native}}
	const left = "The internet, behind an exit node, isn't in the matrix or the baseline yet (#173)."
	for _, c := range []struct {
		exits []string
		on    int // how many of them, from the first
		caps  engine.Capabilities
		want  string
	}{
		{nil, 0, refuses("#249"), ""},
		{[]string{"exit-1"}, 1, refuses("#249"), "This engine's lab has exit-1 as an ordinary device, and not as an exit node. Every path to the internet is REFUSED, since the engine can't build one yet (#249). " + left},
		{[]string{"exit-1", "exit-2"}, 2, refuses("#249, if a test shows it"), "This engine's lab has exit-1 and exit-2 as ordinary devices, and not as exit nodes. Every path to the internet is REFUSED, since the engine can't build one yet (#249). " + left},
		{[]string{"exit-1"}, 0, nil, "This engine's lab has exit-1 as an ordinary device, and not as an exit node. Every path to the internet is REFUSED, since the engine can't build one yet. " + left},
		{nil, 0, builds, ""},
		{[]string{"exit-1"}, 1, builds, left + " Only your tests check the paths to it."},
		{[]string{"exit-1", "exit-2"}, 1, builds, left + " Only your tests check the paths to it."},
		{[]string{"exit-1"}, 0, builds, left + " Your tests can't prove a path to it either: tofu/ doesn't turn on 0.0.0.0/0 for exit-1."},
		{[]string{"exit-1", "exit-2"}, 2, builds, left + "\nexit-1 and exit-2 are each on as an exit node, and nothing says which one a device uses. So the lab has them as ordinary devices, and every path to the internet is REFUSED."},
	} {
		p := &project.Project{Lab: withExits(project.Lab{}, c.exits...)}
		for i, name := range c.exits {
			d := model.Device{Name: name, ExitNode: true}
			if i < c.on {
				d.Routes.Enabled = []netip.Prefix{model.ExitRoute}
			}
			p.Tailnet.Devices = append(p.Tailnet.Devices, d)
		}
		if got := strings.Join(ExitNodeWarnings(p, c.caps), "\n"); got != c.want {
			t.Errorf("%q: %q, want %q", c.exits, got, c.want)
		}
	}
}

func withExits(lab project.Lab, names ...string) project.Lab {
	lab.Devices = map[string]project.LabDevice{"laptop": {}}
	for _, name := range names {
		lab.Devices[name] = project.LabDevice{ExitNode: true}
	}
	return lab
}

func withLAN(lab project.Lab) project.Lab {
	lab.LANs = map[string]project.LabLAN{"office": {Range: "10.20.0.0/24", Router: "server", Hosts: map[string]project.LabHost{"printer": {IP: "10.20.0.15"}}}}
	return lab
}

// A change that opens a printer to everyone must not read as no change: the
// diff says what it doesn't look at, wherever it's read.
func TestDiffSaysLANsArentCompared(t *testing.T) {
	run := func() *Run {
		m := &Matrix{Cells: []CellResult{{From: "laptop", To: "server", Protocol: "tcp", Port: 443, State: CellOpen}}}
		m.count()
		return &Run{Engine: "headscale", Version: "v", Matrix: m}
	}
	none := project.Lab{}
	for name, c := range map[string]struct {
		base, now project.Lab
		warns     bool
	}{
		"no LAN": {none, none, false}, "in both": {withLAN(none), withLAN(none), true}, "a new one": {none, withLAN(none), true}, "one that's gone": {withLAN(none), none, true},
	} {
		d, err := NewDiff(DiffSide{Lab: c.base, Run: run()}, DiffSide{Lab: c.now, Run: run()})
		if err != nil {
			t.Fatal(err)
		}
		var page, text bytes.Buffer
		if err := WriteDiffMarkdown(&page, d); err != nil {
			t.Fatal(err)
		}
		if err := WriteDiffText(&text, d); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(d.Warnings, lansNotCompared); got != c.warns {
			t.Errorf("%s: warnings %q", name, d.Warnings)
		}
		if got := strings.Contains(page.String(), lansNotCompared); got != c.warns {
			t.Errorf("%s: the page says %q", name, page.String())
		}
		if strings.Contains(page.String(), "Only the devices and the `listen:` ports in `lab.yaml` are checked") == c.warns {
			t.Errorf("%s: the page says of what's checked: %s", name, page.String())
		}
		if got := strings.HasPrefix(text.String(), "The only path checked between devices is unchanged"); got != c.warns {
			t.Errorf("%s: %s", name, text.String())
		}
	}
	// The same of the internet behind an exit node, in either version or both.
	exit, plain := withExits(none, "exit-1"), withExits(none)
	for name, c := range map[string][2]project.Lab{"in both": {exit, exit}, "a new one": {plain, exit}, "one that's gone": {exit, plain}} {
		d, err := NewDiff(DiffSide{Lab: c[0], Run: run()}, DiffSide{Lab: c[1], Run: run()})
		if err != nil {
			t.Fatal(err)
		}
		var page bytes.Buffer
		if err := WriteDiffMarkdown(&page, d); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d.Warnings, []string{exitsNotCompared}) || !strings.HasPrefix(d.Title, "The only path checked between devices is unchanged") ||
			strings.Count(page.String(), exitsNotCompared) != 1 || !strings.Contains(page.String(), "and the `listen:` ports on them, are checked") {
			t.Errorf("an exit node, %s: %q, warns %q\n%s", name, d.Title, d.Warnings, page.String())
		}
	}
	// With an SSH server too, it says both, and the page names what is checked.
	both := withLAN(project.Lab{Devices: map[string]project.LabDevice{"server": {SSH: true}}})
	d, err := NewDiff(DiffSide{Lab: none, Run: run()}, DiffSide{Lab: both, Run: run()})
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	if err := WriteDiffMarkdown(&page, d); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Warnings, []string{lansNotCompared, loginsNotCompared}) ||
		!strings.HasSuffix(strings.TrimSpace(page.String()), "with their `listen:` ports and SSH servers, are checked. A change that opens any other port isn't seen here. "+lansNotCompared+" "+loginsNotCompared) {
		t.Errorf("with a LAN and an SSH server: %q\n%s", d.Warnings, page.String())
	}
	if d.Title != "The only path checked between devices is unchanged" {
		t.Errorf("with a LAN and an SSH server: %q", d.Title)
	}
}
