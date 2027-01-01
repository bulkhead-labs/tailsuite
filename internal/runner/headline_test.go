package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/templates"
)

var (
	notFound  = policy.AllowAll{State: policy.AllowAllNotFound}
	firstRule = policy.AllowAll{State: policy.AllowAllFound, Rule: "/grants/0"}
)

const noAllowAll = "This policy has no allow-all rule (* to * on every port)."

// to is paths to one port with these states, in turn: "o" open, "c" closed,
// "u" UNKNOWN and "r" REFUSED. Each comes from a device of its own.
func to(port int, states string) []CellResult {
	var out []CellResult
	for i, s := range states {
		out = append(out, CellResult{From: fmt.Sprintf("n%d", i), To: "target", Protocol: "tcp", Port: port, Probe: "tcp",
			State: map[rune]CellState{'o': CellOpen, 'c': CellClosed, 'u': CellUnknown, 'r': CellRefused}[s]})
	}
	return out
}

func headlineOf(cells ...[]CellResult) *Headline {
	return NewHeadline(&Matrix{Cells: slices.Concat(cells...)}, notFound, false)
}

// The first line, for every mix of up to three paths and the longer ones
// decision 0050 gives.
func TestHeadlineTitle(t *testing.T) {
	for states, want := range map[string]string{
		"o": "The only path checked is open.",
		"c": "The only path checked is closed.",
		"u": "The only path couldn't be proven open or closed.",

		"oo": "Both paths checked are open.",
		"oc": "1 of the 2 paths checked is open.",
		"cc": "Neither of the 2 paths checked is open.",
		"ou": "1 of 2 paths is open, and 1 couldn't be proven.",
		"cu": "1 of 2 paths couldn't be proven. The other is closed.",
		"uu": "Neither of the 2 paths could be proven open or closed.",

		"ooo": "All 3 paths checked are open.",
		"ooc": "2 of the 3 paths checked are open.",
		"occ": "1 of the 3 paths checked is open.",
		"ccc": "None of the 3 paths checked is open.",
		"oou": "2 of 3 paths are open, and 1 couldn't be proven.",
		"ocu": "1 of 3 paths is open, 1 is closed, and 1 couldn't be proven.",
		"ouu": "1 of 3 paths is open, and 2 couldn't be proven.",
		"ccu": "1 of 3 paths couldn't be proven. The other 2 are closed.",
		"cuu": "2 of 3 paths couldn't be proven. The other is closed.",
		"uuu": "None of the 3 paths could be proven open or closed.",

		"ooooooooo": "All 9 paths checked are open.",
		"ooocccccc": "3 of the 9 paths checked are open.",
		"ccccccccc": "None of the 9 paths checked is open.",
		"ooooooour": "7 of 9 paths are open, and 2 couldn't be proven.",
		"ooocccccu": "3 of 9 paths are open, 5 are closed, and 1 couldn't be proven.",
		"cccccccrr": "2 of 9 paths couldn't be proven. The other 7 are closed.",
		"rrrrrrrrr": "None of the 9 paths could be proven open or closed.",
	} {
		// REFUSED counts as UNKNOWN does: neither was proven.
		for _, s := range []string{states, strings.ReplaceAll(states, "u", "r")} {
			if got := headlineOf(to(80, s)).Title; got != want {
				t.Errorf("%s: %q, want %q", s, got, want)
			}
		}
	}
}

// The second line, on a target whose port 80 isn't an admin port.
func TestHeadlineDetail(t *testing.T) {
	for _, c := range []struct {
		web, ssh, db string // the paths to 80, 22 and 5432
		want         string
	}{
		// Some open.
		{"oooooo", "", "ooo", "3 of the open paths reach an admin port (Postgres, 5432)."},
		{"oo", "", "o", "1 of the open paths reaches an admin port (Postgres, 5432)."},
		{"cc", "", "ooo", "The 3 open paths reach an admin port (Postgres, 5432)."},
		{"cc", "", "oc", "The only open path reaches an admin port (Postgres, 5432)."},
		{"o", "oo", "o", "3 of the open paths reach an admin port (SSH, 22; Postgres, 5432)."},
		{"o", "cc", "o", "1 of the open paths reaches an admin port (Postgres, 5432)."},
		// Some open, and some not proven.
		{"ooc", "", "ocu", "1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven."},
		{"o", "", "oouu", "2 of the open paths reach an admin port (Postgres, 5432). 2 more paths to an admin port couldn't be proven."},
		{"o", "u", "o", "1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port (SSH, 22) couldn't be proven."},
		{"o", "o", "ou", "2 of the open paths reach an admin port (SSH, 22; Postgres, 5432). 1 more path to an admin port (Postgres, 5432) couldn't be proven."},
		// Every open one does, and yet another path may be open too.
		{"u", "", "o", "The one path proven open reaches an admin port (Postgres, 5432)."},
		{"cr", "", "oc", "The one path proven open reaches an admin port (Postgres, 5432)."},
		{"cu", "", "ooo", "The 3 paths proven open reach an admin port (Postgres, 5432)."},
		{"cc", "", "ou", "The one path proven open reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven."},
		{"", "u", "oo", "The 2 paths proven open reach an admin port (Postgres, 5432). 1 more path to an admin port (SSH, 22) couldn't be proven."},
		// None open.
		{"o", "", "c", "The only path to an admin port (Postgres, 5432) is closed."},
		{"o", "", "cc", "Neither of the 2 paths to an admin port (Postgres, 5432) is open."},
		{"o", "c", "cc", "None of the 3 paths to an admin port (SSH, 22; Postgres, 5432) is open."},
		{"o", "", "ccu", "1 of the 3 paths to an admin port (Postgres, 5432) couldn't be proven. The other 2 are closed."},
		{"o", "", "cuu", "2 of the 3 paths to an admin port (Postgres, 5432) couldn't be proven. The other is closed."},
		{"o", "", "u", "The only path to an admin port (Postgres, 5432) couldn't be proven open or closed."},
		{"o", "", "uur", "None of the 3 paths to an admin port (Postgres, 5432) could be proven open or closed."},
		// None declared.
		{"oo", "", "", "No admin port is declared in lab.yaml, so none was checked."},
	} {
		h := headlineOf(to(80, c.web), to(22, c.ssh), to(5432, c.db))
		devices := max(len(c.web), len(c.ssh), len(c.db)) + 1
		if want := fmt.Sprintf("%d devices. %s", devices, c.want); h.Detail != want {
			t.Errorf("%+v: %q, want %q", c, h.Detail, want)
		}
	}
}

// For every mix of up to six paths, some to an admin port: the numbers are
// the cells' own, and with even one unproven path nothing says "all", or
// gives the open or closed ones as if there could be no more.
func TestHeadlineNeverRoundsUp(t *testing.T) {
	number := regexp.MustCompile(`\d+`)
	all := regexp.MustCompile(`(?i)\b(all|both|every|each)\b`)
	noMore := regexp.MustCompile(`(?i)\bthe (only|one|\d+) (open|closed)\b`)
	mixes := 0
	for n := 1; n <= 6; n++ {
		for i := range pow(3, n) {
			states := ""
			for x := i; len(states) < n; x /= 3 {
				states += string("ocu"[x%3])
			}
			for admin := range n + 1 {
				mixes++
				web, db := to(80, states[admin:]), to(5432, states[:admin])
				h := headlineOf(web, db)
				open, closed, unproven := strings.Count(states, "o"), strings.Count(states, "c"), strings.Count(states, "u")
				said := h.Title + " " + h.Detail
				if unproven > 0 && all.MatchString(said) {
					t.Errorf("%s/%d: %q, with %d not proven", states, admin, said, unproven)
				}
				if unproven > 0 && noMore.MatchString(said) {
					t.Errorf("%s/%d: %q leaves no room for the %d not proven", states, admin, said, unproven)
				}
				if unproven > 0 && !strings.Contains(h.Title, "couldn't be proven") && !strings.Contains(h.Title, "could be proven") {
					t.Errorf("%s/%d: %q doesn't say that %d couldn't be proven", states, admin, h.Title, unproven)
				}
				if unproven == 0 && strings.Contains(said, "proven") {
					t.Errorf("%s/%d: %q, with nothing unproven", states, admin, said)
				}
				// Take the title apart again, and compare it with the cells.
				if n > 2 {
					var nums []int
					for _, d := range number.FindAllString(h.Title, -1) {
						v, _ := strconv.Atoi(d)
						nums = append(nums, v)
					}
					var want []int
					switch {
					case open == n, closed == n, unproven == n:
						want = []int{n}
					case unproven == 0:
						want = []int{open, n}
					case open == 0 && closed == 1:
						want = []int{unproven, n} // "The other is closed."
					case open == 0:
						want = []int{unproven, n, closed}
					case closed == 0:
						want = []int{open, n, unproven}
					default:
						want = []int{open, n, closed, unproven}
					}
					if !slices.Equal(nums, want) {
						t.Errorf("%s/%d: %q has %v, want %v", states, admin, h.Title, nums, want)
					}
				}
				if (closed > 0) && !strings.Contains(h.Title, "closed") && unproven > 0 {
					t.Errorf("%s/%d: %q leaves out %d closed", states, admin, h.Title, closed)
				}
				if closed == 0 && regexp.MustCompile(`(is|are) closed`).MatchString(h.Title) {
					t.Errorf("%s/%d: %q, with none closed", states, admin, h.Title)
				}
				// The admin counts add up to the admin cells.
				var got AdminPortPaths
				if len(h.AdminPorts) == 1 {
					got = h.AdminPorts[0]
				}
				want := AdminPortPaths{Port: 5432, Name: "Postgres", Open: strings.Count(states[:admin], "o"),
					Closed: strings.Count(states[:admin], "c"), Unproven: strings.Count(states[:admin], "u")}
				if admin == 0 {
					want = AdminPortPaths{}
				}
				if got != want {
					t.Errorf("%s/%d: %+v, want %+v", states, admin, got, want)
				}
				if regexp.MustCompile(`\b1 (paths|are|of the open paths reach )|\b([2-9]) (is|path )`).MatchString(said) {
					t.Errorf("%s/%d: %q doesn't agree in number", states, admin, said)
				}
			}
		}
	}
	if mixes < 5000 {
		t.Errorf("only %d mixes", mixes)
	}
}

func pow(b, e int) int {
	n := 1
	for range e {
		n *= b
	}
	return n
}

// An admin port is known by what carries its traffic, and a state nobody has
// thought of yet is not proven.
func TestHeadlineCountsByProtocol(t *testing.T) {
	web := to(9200, "oo")
	web[0].Probe, web[1].Probe = "http", "http"
	udp := to(5432, "ooo")
	for i := range udp {
		udp[i].Protocol, udp[i].Probe = "udp", "udp"
	}
	h := headlineOf(web, udp)
	if h.Title != "All 5 paths checked are open." || h.Detail != "4 devices. 2 of the open paths reach an admin port (Elasticsearch, 9200)." {
		t.Errorf("%q %q", h.Title, h.Detail)
	}
	if want := []AdminPortPaths{{Port: 9200, Name: "Elasticsearch", Open: 2}}; !slices.Equal(h.AdminPorts, want) {
		t.Errorf("admin ports %+v, want %+v", h.AdminPorts, want)
	}
	if h := headlineOf(udp); h.Detail != "4 devices. No admin port is declared in lab.yaml, so none was checked." || h.AdminPorts != nil {
		t.Errorf("UDP 5432 alone: %q %+v", h.Detail, h.AdminPorts)
	}
	odd := to(80, "oc")
	odd[1].State = "something-new"
	if h := headlineOf(odd); h.Title != "1 of 2 paths is open, and 1 couldn't be proven." {
		t.Errorf("an unknown state: %q", h.Title)
	}
}

// The third line. Traffic can withhold the claim, and never makes it.
func TestHeadlinePolicy(t *testing.T) {
	const cant = "Can't tell whether this policy is allow-all: "
	unclear := func(rule, cause string) policy.AllowAll {
		return policy.AllowAll{State: policy.AllowAllUnclear, Rule: rule, Cause: cause}
	}
	noSection := policy.AllowAll{State: policy.AllowAllFound, Cause: policy.CauseNoSection}
	for _, c := range []struct {
		reading policy.AllowAll
		states  string
		want    string
		state   policy.AllowAllState
		cause   string
	}{
		{firstRule, "ooo", "This policy is allow-all: grant 1 lets every device reach every other on every port.", policy.AllowAllFound, ""},
		{policy.AllowAll{State: policy.AllowAllFound, Rule: "/acls/1"}, "ooo", "This policy is allow-all: acl 2 lets every device reach every other on every port.", policy.AllowAllFound, ""},
		{policy.AllowAll{State: policy.AllowAllFound, Rule: "/ACLs/1"}, "ooo", "This policy is allow-all: acl 2 lets every device reach every other on every port.", policy.AllowAllFound, ""},
		{policy.AllowAll{State: policy.AllowAllFound, Rule: "/Grants/0"}, "ooo", "This policy is allow-all: grant 1 lets every device reach every other on every port.", policy.AllowAllFound, ""},
		{firstRule, "rrr", "This policy is allow-all: grant 1 lets every device reach every other on every port.", policy.AllowAllFound, ""},
		{noSection, "ooo", "This policy is allow-all: with no acls or grants section, Tailscale lets every device reach every other on every port.", policy.AllowAllFound, policy.CauseNoSection},
		{notFound, "ooo", noAllowAll, policy.AllowAllNotFound, ""},
		{notFound, "ccc", noAllowAll, policy.AllowAllNotFound, ""},
		{firstRule, "occ", cant + "grant 1 covers every device and port, but 2 paths were proven closed.", policy.AllowAllUnclear, "closed-path"},
		{firstRule, "ouc", cant + "grant 1 covers every device and port, but 1 path was proven closed.", policy.AllowAllUnclear, "closed-path"},
		{noSection, "occ", cant + "with no acls or grants section it covers every device and port, but 2 paths were proven closed.", policy.AllowAllUnclear, "closed-path"},
		{unclear("/grants/0", policy.CausePosture), "rrr", cant + "grant 1 covers every device and port, but only for devices that meet its srcPosture.", policy.AllowAllUnclear, policy.CausePosture},
		{unclear("/grants/0", policy.CausePosture), "rcc", cant + "grant 1 covers every device and port, but only for devices that meet its srcPosture.", policy.AllowAllUnclear, policy.CausePosture},
		{unclear("/grants/2", policy.CauseDefaultPosture), "rrr", cant + "grant 3 covers every device and port, but defaultSrcPosture limits who it applies to.", policy.AllowAllUnclear, policy.CauseDefaultPosture},
		{unclear("", policy.CauseDefaultPosture), "rrr", cant + "with no acls or grants section it covers every device and port, but defaultSrcPosture limits who it applies to.", policy.AllowAllUnclear, policy.CauseDefaultPosture},
		{unclear("/grants/0", policy.CauseVia), "rrr", cant + "grant 1 covers every device and port, but only through the routers in its via.", policy.AllowAllUnclear, policy.CauseVia},
		{unclear("/acls/0", policy.CausePorts), "rrr", cant + "tailsuite can't read every port of acl 1.", policy.AllowAllUnclear, policy.CausePorts},
		{unclear("", policy.CauseUnknownKey), "rrr", cant + "it has a key tailsuite doesn't know.", policy.AllowAllUnclear, policy.CauseUnknownKey},
		{unclear("", policy.CauseDuplicateKey), "rrr", cant + "it has a key written twice.", policy.AllowAllUnclear, policy.CauseDuplicateKey},
		{unclear("/grants/0", policy.CauseNull), "rrr", cant + "it has a null where a value belongs.", policy.AllowAllUnclear, policy.CauseNull},
		{unclear("/acls/1", policy.CauseForm), "rrr", cant + "part of acl 2, or of what it names, is missing or isn't in a form Tailscale's docs give there.", policy.AllowAllUnclear, policy.CauseForm},
		{unclear("", causeTofu), "rrr", cant + "tofu/ isn't tailsuite's module alone, so this policy may not be what it applies.", policy.AllowAllUnclear, "tofu"},
		{policy.AllowAll{}, "ooo", cant + "tailsuite couldn't read it.", policy.AllowAllUnclear, policy.CauseNoPolicy},
	} {
		h := NewHeadline(&Matrix{Cells: to(80, c.states)}, c.reading, false)
		if h.Policy != c.want || h.AllowAll.State != c.state || h.AllowAll.Cause != c.cause {
			t.Errorf("%+v on %s:\n %q %+v\nwant\n %q %s %s", c.reading, c.states, h.Policy, h.AllowAll, c.want, c.state, c.cause)
		}
	}
}

// loadTemplate reads a template as a project, with its policy as edited.
func loadTemplate(t *testing.T, name string, edit func(string) string) *project.Project {
	t.Helper()
	files, err := templates.Files(name)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		files[project.PolicyFile] = []byte(edit(string(files[project.PolicyFile])))
	}
	dir := t.TempDir()
	if err := templates.Write(dir, files); err != nil {
		t.Fatal(err)
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// lowered are both engines' copies of a project's policy, with what each
// engine can do: the planner reads nothing else of an engine.
func lowered(t *testing.T, p *project.Project) map[string]func() (engine.Capabilities, engine.Lowering) {
	t.Helper()
	out := map[string]func() (engine.Capabilities, engine.Lowering){}
	for name, e := range map[string]interface {
		Capabilities() engine.Capabilities
	}{headscale.Name: headscale.New(headscale.Config{}), tailscale.Name: tailscale.New(tailscale.Config{})} {
		low, err := headscale.Lower(p.Tailnet)
		if name == tailscale.Name {
			low, err = tailscale.Lower(p.Tailnet)
		}
		if err == nil {
			err = low.Err()
		}
		// Only the engine that's asked for has to take the policy.
		out[name] = func() (engine.Capabilities, engine.Lowering) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return e.Capabilities(), low
		}
	}
	return out
}

// scriptedRun runs a template's own cells, as each engine plans them, on a
// scripted lab where only the open paths get through.
func scriptedRun(t *testing.T, p *project.Project, open []string, o suite.Options, planned ...suite.Planned) map[string]*Run {
	t.Helper()
	out := map[string]*Run{}
	for name, on := range lowered(t, p) {
		caps, low := on()
		s := &scripted{open: open}
		for n := range p.Lab.Devices {
			s.nodes = append(s.nodes, n)
		}
		slices.Sort(s.nodes)
		out[name] = execute(t, Config{Sandbox: s, Lab: s, Engine: name, Version: name, Project: p, Options: o,
			Matrix: suite.BuildMatrix(p, caps, low, o)}, planned...)
	}
	return out
}

var (
	startupOpen = []string{"laptop>server:80", "bobs-laptop>server:80", "server>db:5432"}
	everyPath   = []string{
		"laptop>server:80", "bobs-laptop>server:80", "db>server:80",
		"laptop>server:9000", "bobs-laptop>server:9000", "db>server:9000",
		"laptop>db:5432", "bobs-laptop>db:5432", "server>db:5432",
	}
)

// What each template says, on both engines. It's their own cells, planned
// from their own files, on a scripted lab; the integration tests do the same
// with real traffic.
func TestHeadlineOnTheTemplates(t *testing.T) {
	startup := []string{
		"3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.",
		"4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",
		noAllowAll,
	}
	wideOpen := []string{
		"All 9 paths checked are open.",
		"4 devices. 3 of the open paths reach an admin port (Postgres, 5432).",
		"This policy is allow-all: grant 1 lets every device reach every other on every port.",
	}
	for _, c := range []struct {
		template string
		open     []string
		want     []string
	}{{"startup", startupOpen, startup}, {"wide-open", everyPath, wideOpen}} {
		p := loadTemplate(t, c.template, nil)
		for engine, run := range scriptedRun(t, p, c.open, suite.Options{}) {
			h := run.Headline
			if got := []string{h.Title, h.Detail, h.Policy}; !slices.Equal(got, c.want) || !h.Leads {
				t.Errorf("%s on %s, leads %v:\n%s", c.template, engine, h.Leads, strings.Join(got, "\n"))
			}
		}
		// A listener nobody declared, such as the baseline pack's stand-ins
		// (#32), isn't counted, even when every device reaches it.
		extra := slices.Concat(c.open, []string{"laptop>db:6379", "bobs-laptop>db:6379", "server>db:6379"})
		for engine, run := range scriptedRun(t, p, extra, suite.Options{}) {
			if got := []string{run.Headline.Title, run.Headline.Detail, run.Headline.Policy}; !slices.Equal(got, c.want) || len(run.Matrix.Cells) != 9 {
				t.Errorf("%s on %s, with an undeclared listener: %d cells\n%s", c.template, engine, len(run.Matrix.Cells), strings.Join(got, "\n"))
			}
		}
	}
}

// protocolsProject is synthetic: laptop reaches dns on UDP 53 only, dns
// reaches db on 5432 over TCP and UDP, and db also listens on TCP 9000. That
// makes ten paths, four of them over UDP.
const protocolsProject = "../suite/testdata/protocols"

// protocolsUnder writes that project with one grant for its policy, open to
// every device on ip, and gives its folder.
func protocolsUnder(t *testing.T, ip string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(protocolsProject)); err != nil {
		t.Fatal(err)
	}
	policy := `{"tagOwners": {"tag:dns": ["autogroup:admin"], "tag:db": ["autogroup:admin"]}, "grants": [{"src": ["*"], "dst": ["*"], "ip": [` + ip + `]}]}`
	if err := os.WriteFile(filepath.Join(dir, project.PolicyFile), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// UDP paths count as paths, one apart from TCP's on the same port. None is
// ever a path to an admin port, whatever its number. One that wasn't proven
// is neither open nor closed, and one proven closed withholds allow-all.
func TestHeadlineOverUDP(t *testing.T) {
	const allowAll = "This policy is allow-all: grant 1 lets every device reach every other on every port."
	tcp := []string{"laptop>dns:53", "db>dns:53", "laptop>db:5432", "dns>db:5432", "laptop>db:9000", "dns>db:9000"}
	udp := []string{"laptop>dns:53/udp", "db>dns:53/udp", "laptop>db:5432/udp", "dns>db:5432/udp"}
	for name, c := range map[string]struct {
		dir   string
		open  []string
		lost  bool // nothing listens on UDP, though lab.yaml says so
		want  [3]string
		admin AdminPortPaths
	}{
		"as the project is": {
			protocolsProject, []string{"laptop>dns:53/udp", "dns>db:5432", "dns>db:5432/udp"}, false,
			[3]string{"3 of the 10 paths checked are open.", "3 devices. 1 of the open paths reaches an admin port (Postgres, 5432).", noAllowAll},
			AdminPortPaths{Open: 1, Closed: 1},
		},
		"5432 open over UDP alone": {
			protocolsProject, []string{"laptop>db:5432/udp", "dns>db:5432/udp"}, false,
			[3]string{"2 of the 10 paths checked are open.", "3 devices. Neither of the 2 paths to an admin port (Postgres, 5432) is open.", noAllowAll},
			AdminPortPaths{Closed: 2},
		},
		"UDP not proven": {
			protocolsProject, []string{"dns>db:5432"}, true,
			[3]string{"1 of 10 paths is open, 5 are closed, and 4 couldn't be proven.", "3 devices. The one path proven open reaches an admin port (Postgres, 5432).", noAllowAll},
			AdminPortPaths{Open: 1, Closed: 1},
		},
		"allow-all": {
			protocolsUnder(t, `"*"`), slices.Concat(tcp, udp), false,
			[3]string{"All 10 paths checked are open.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).", allowAll},
			AdminPortPaths{Open: 2},
		},
		"allow-all, UDP not proven": {
			protocolsUnder(t, `"*"`), tcp, true,
			[3]string{"6 of 10 paths are open, and 4 couldn't be proven.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).", allowAll},
			AdminPortPaths{Open: 2},
		},
		"allow-all, UDP closed": {
			protocolsUnder(t, `"*"`), tcp, false,
			[3]string{
				"6 of the 10 paths checked are open.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).",
				"Can't tell whether this policy is allow-all: grant 1 covers every device and port, but 4 paths were proven closed.",
			},
			AdminPortPaths{Open: 2},
		},
		"every TCP port": {
			protocolsUnder(t, `"tcp:*"`), tcp, false,
			[3]string{"6 of the 10 paths checked are open.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).", noAllowAll},
			AdminPortPaths{Open: 2},
		},
		"every TCP port, and every UDP port": {
			protocolsUnder(t, `"tcp:*", "udp:*"`), slices.Concat(tcp, udp), false,
			[3]string{"All 10 paths checked are open.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).", allowAll},
			AdminPortPaths{Open: 2},
		},
	} {
		p, err := project.Load(c.dir)
		if err != nil {
			t.Fatal(err)
		}
		for engine, on := range lowered(t, p) {
			caps, low := on()
			s := &scripted{nodes: []string{"db", "dns", "laptop"}, open: c.open}
			if c.lost {
				s.reply = func(_, _ string, spec agent.ProbeSpec) *agent.ProbeResult {
					if spec.Proto != "udp" {
						return nil
					}
					return &agent.ProbeResult{Outcome: agent.Refused, Detail: "port unreachable"}
				}
			}
			h := execute(t, Config{Sandbox: s, Lab: s, Project: p, Matrix: suite.BuildMatrix(p, caps, low, suite.Options{})}).Headline
			if got := [3]string{h.Title, h.Detail, h.Policy}; got != c.want {
				t.Errorf("%s, on %s:\n%s\nwant:\n%s", name, engine, strings.Join(got[:], "\n"), strings.Join(c.want[:], "\n"))
			}
			c.admin.Port, c.admin.Name = 5432, "Postgres"
			if !slices.Equal(h.AdminPorts, []AdminPortPaths{c.admin}) {
				t.Errorf("%s, on %s: admin ports %+v, want %+v", name, engine, h.AdminPorts, c.admin)
			}
		}
	}
}

// No form called allow-all is called that while a path is proven closed.
func TestAClosedPathWithholdsAllowAll(t *testing.T) {
	for engine, run := range scriptedRun(t, loadTemplate(t, "wide-open", nil), everyPath[:7], suite.Options{}) {
		h := run.Headline
		if h.Title != "7 of the 9 paths checked are open." || h.AllowAll != (policy.AllowAll{State: policy.AllowAllUnclear, Rule: "/grants/0", Cause: causeClosedPath}) ||
			h.Policy != "Can't tell whether this policy is allow-all: grant 1 covers every device and port, but 2 paths were proven closed." {
			t.Errorf("%s: %+v", engine, h)
		}
	}
}

// The JSON other parts read (docs/architecture.md): #140 and #143 rely on it.
func TestHeadlineJSON(t *testing.T) {
	run := scriptedRun(t, loadTemplate(t, "startup", nil), startupOpen, suite.Options{})[headscale.Name]
	var b bytes.Buffer
	if err := WriteJSON(&b, run); err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b.Bytes(), &keys); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := json.Compact(&got, keys["headline"]); err != nil {
		t.Fatal(err)
	}
	want := `{"title":"3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.",` +
		`"detail":"4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",` +
		`"policy":"This policy has no allow-all rule (* to * on every port).","leads":true,` +
		`"adminPorts":[{"port":5432,"name":"Postgres","open":1,"closed":1,"unproven":1}],"allowAll":{"state":"not-found"}}`
	if got.String() != want {
		t.Errorf("shown:\n%s\nwant:\n%s", got.String(), want)
	}
	// It reads back as it was, and it's one more key: a run without one, as
	// an older version saved it, has none.
	var back Run
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || Compare(run, &back) != nil {
		t.Errorf("read back: %v %q", err, Compare(run, &back))
	}
	run.Headline = nil
	if old, err := json.Marshal(run); err != nil || strings.Contains(string(old), `"headline"`) {
		t.Errorf("a run with no headline writes one: %v", err)
	}
}

// A run that counted no path says why, with no number that could read as
// "none open", and never leads.
func TestHeadlineWithNothingCounted(t *testing.T) {
	const allowAll = "This policy is allow-all: grant 1 lets every device reach every other on every port."
	p := loadTemplate(t, "wide-open", nil)
	for name, c := range map[string]struct {
		o    suite.Options
		want string
	}{
		"--run":             {suite.Options{Run: "web"}, "Open paths weren't checked in this run (--run web)."},
		"--only":            {suite.Options{Only: []string{"smoke", "slow"}}, "Open paths weren't checked in this run (only smoke, slow)."},
		"the page's button": {suite.Options{Test: "engineers reach the web tier"}, "Open paths weren't checked in this run (test engineers reach the web tier)."},
	} {
		for engine, run := range scriptedRun(t, p, everyPath, c.o) {
			if h := run.Headline; h == nil || h.Title != c.want || h.Detail != "" || h.Leads || h.AdminPorts != nil || h.Policy != allowAll {
				t.Errorf("%s on %s: %+v", name, engine, h)
			}
		}
	}
	// --skip leaves out tests, not paths.
	for engine, run := range scriptedRun(t, p, everyPath, suite.Options{Skip: []string{"slow"}}) {
		if h := run.Headline; h.Title != "All 9 paths checked are open." || !h.Leads {
			t.Errorf("--skip on %s: %+v", engine, h)
		}
	}
	h := headlineOf()
	if h.Title != "No path to check: that takes two devices, and a listen: entry or ssh: true in lab.yaml." || h.Detail != "" || h.Leads || h.Policy != noAllowAll {
		t.Errorf("no path: %+v", h)
	}
	// A run asked for no matrix has no headline either.
	if h := NewHeadline(nil, firstRule, false); h != nil {
		t.Errorf("no matrix: %+v", h)
	}
}

// A project whose tofu/ applies more than tailsuite's module: every path is
// REFUSED, and what's in force isn't the policy file alone.
func TestHeadlineWhenAllIsRefused(t *testing.T) {
	for _, name := range templates.Names() {
		p := loadTemplate(t, name, nil)
		for engine, on := range lowered(t, p) {
			caps, low := on()
			run := RefuseAll(engine, engine, suite.Options{}, []suite.Planned{plannedTest("a", "laptop>db:5432", suite.Deny)}, suite.BuildMatrix(p, caps, low, suite.Options{}), nil, nil, "tofu/ applies more")
			h := run.Headline
			if h.Title != "None of the 9 paths could be proven open or closed." ||
				h.Detail != "4 devices. None of the 3 paths to an admin port (Postgres, 5432) could be proven open or closed." ||
				h.Policy != "Can't tell whether this policy is allow-all: tofu/ isn't tailsuite's module alone, so this policy may not be what it applies." || !h.Leads {
				t.Errorf("%s on %s: %+v", name, engine, h)
			}
		}
	}
	if run := RefuseAll("x", "x", suite.Options{}, nil, nil, nil, nil, "tofu/ applies more"); run.Headline != nil {
		t.Errorf("with no matrix: %+v", run.Headline)
	}
}

// A headline can't outlive the cells it counted.
func TestHeadlineIsTakenBack(t *testing.T) {
	p := loadTemplate(t, "wide-open", nil)
	const allowAll = "This policy is allow-all: grant 1 lets every device reach every other on every port."
	const none = "None of the 9 paths could be proven open or closed."
	for engine, run := range scriptedRun(t, p, everyPath[:7], suite.Options{}) {
		run.Unprove("the policy changed")
		// With no path closed any more, the file's own reading stands.
		if h := run.Headline; h.Title != none || h.Policy != allowAll || h.AllowAll != firstRule {
			t.Errorf("%s: %+v", engine, h)
		}
	}
	// The matrix's own closing checks come before it's written.
	caps, low := lowered(t, p)[headscale.Name]()
	for name, c := range map[string]struct {
		after int // which of the two asks fails
		want  string
	}{"after the tests": {1, none}, "after the matrix": {2, none}, "never": {3, "All 9 paths checked are open."}} {
		s := &scripted{nodes: []string{"bobs-laptop", "db", "laptop", "server"}, open: everyPath}
		asked := 0
		run := execute(t, Config{Sandbox: s, Lab: s, Project: p, Matrix: suite.BuildMatrix(p, caps, low, suite.Options{}), Holds: func(context.Context) error {
			if asked++; asked == c.after {
				return errScripted
			}
			return nil
		}})
		if run.Headline.Title != c.want {
			t.Errorf("the policy was replaced %s: %q, want %q", name, run.Headline.Title, c.want)
		}
	}
	s := &scripted{nodes: []string{"bobs-laptop", "db", "laptop", "server"}, open: everyPath}
	run := execute(t, Config{Sandbox: s, Lab: s, Project: p, Matrix: suite.BuildMatrix(p, caps, low, suite.Options{}), afterTests: func() { s.moveListeners("db") }})
	if want := "6 of 9 paths are open, and 3 couldn't be proven."; run.Headline.Title != want {
		t.Errorf("db's listeners changed: %q, want %q", run.Headline.Title, want)
	}
}

// Which goes first in the text, and that it says exactly what the JSON does.
func TestHeadlineOrder(t *testing.T) {
	p := loadTemplate(t, "wide-open", nil)
	allow := plannedTest("engineers reach the web tier", "laptop>server:80", suite.Allow)
	deny := plannedTest("laptops can't reach the database", "laptop>db:5432", suite.Deny)
	for name, c := range map[string]struct {
		o       suite.Options
		planned []suite.Planned
		leads   bool
		exit    int
	}{
		"nothing failed":              {suite.Options{}, []suite.Planned{allow}, true, 0},
		"no test":                     {suite.Options{}, nil, true, 2},
		"a test failed":               {suite.Options{}, []suite.Planned{allow, deny}, false, 1},
		"no path counted":             {suite.Options{Run: "web"}, []suite.Planned{allow}, false, 0},
		"no path counted, one failed": {suite.Options{Run: "web"}, []suite.Planned{allow, deny}, false, 1},
	} {
		run := scriptedRun(t, p, everyPath, c.o, c.planned...)[headscale.Name]
		h := run.Headline
		if h.Leads != c.leads || run.Exit != c.exit {
			t.Errorf("%s: leads %v, exit %d; want %v, %d", name, h.Leads, run.Exit, c.leads, c.exit)
		}
		var text, js bytes.Buffer
		if err := WriteText(&text, run); err != nil {
			t.Fatal(err)
		}
		if err := WriteJSON(&js, run); err != nil {
			t.Fatal(err)
		}
		var read struct {
			Headline struct{ Title, Detail, Policy string }
		}
		if err := json.Unmarshal(js.Bytes(), &read); err != nil {
			t.Fatal(err)
		}
		block := read.Headline.Title + "\n"
		if read.Headline.Detail != "" {
			block += read.Headline.Detail + "\n"
		}
		block += read.Headline.Policy + "\n"
		out := text.String()
		first, tests, tally, matrix := strings.Index(out, block), strings.Index(out, "\n  PASS "), strings.Index(out, " passed, "), strings.Index(out, "What reaches what")
		if strings.Count(out, block) != 1 || strings.Count(out, read.Headline.Title) != 1 {
			t.Errorf("%s: the text doesn't say the JSON's lines once:\n%s", name, out)
			continue
		}
		if (first < tally) != c.leads || (tests >= 0 && (first < tests) != c.leads) || (matrix >= 0 && first > matrix) {
			t.Errorf("%s: the lines are out of order:\n%s", name, out)
		}
		if strings.HasPrefix(out, "tailsuite test: ") && c.leads != strings.HasPrefix(strings.SplitN(out, "\n\n", 2)[1], block+"\n") {
			t.Errorf("%s: want the lines right under the title: %v\n%s", name, c.leads, out)
		}
		if (matrix >= 0) != (c.o.Run == "") || strings.Contains(out, "0 open") {
			t.Errorf("%s: the matrix:\n%s", name, out)
		}
	}
}

// The files a user gets are the ones these tests load.
func TestTemplatesLoadFromDisk(t *testing.T) {
	p := loadTemplate(t, "wide-open", func(s string) string { return strings.Replace(s, `"ip": ["*"]`, `"ip": ["tcp:*"]`, 1) })
	if _, err := os.Stat(filepath.Join(p.Dir, project.LabFile)); err != nil {
		t.Fatal(err)
	}
	for engine, run := range scriptedRun(t, p, everyPath, suite.Options{}) {
		// Every path checked is open, and yet no one rule is allow-all.
		if h := run.Headline; h.Title != "All 9 paths checked are open." || h.Policy != noAllowAll || h.AllowAll != notFound {
			t.Errorf("TCP only on %s: %+v", engine, h)
		}
	}
}
