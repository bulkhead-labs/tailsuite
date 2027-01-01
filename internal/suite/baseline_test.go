package suite

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// writeProject writes a synthetic project with four devices, two of them
// tagged, and the policy given.
func writeProject(t *testing.T, policy, tests string) *project.Project {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/startup")); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"policy.hujson": policy, "tests/startup.yaml": tests} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// planBaseline plans the pack on headscale's lowering.
func planBaseline(t *testing.T, p *project.Project, o Options) *Baseline {
	t.Helper()
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	caps := headscale.New(headscale.Config{}).Capabilities()
	tests, err := ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := Build(p, append(tests, PolicyTests(p.Tailnet.Policy)...), caps, low)
	if err != nil {
		t.Fatal(err)
	}
	pack, _, err := SelectAll(planned, o)
	if err != nil {
		t.Fatal(err)
	}
	return BuildBaseline(p, caps, low, planned, pack)
}

func check(t *testing.T, b *Baseline, name string) BaselineCheck {
	t.Helper()
	i := slices.IndexFunc(b.Checks, func(c BaselineCheck) bool { return c.Check == name })
	if i < 0 {
		t.Fatalf("no check %q in %+v", name, b.Checks)
	}
	return b.Checks[i]
}

const (
	noTests = "version: 1\ntests: []\n"
	tags    = `"tagOwners": {"tag:prod": ["autogroup:admin"], "tag:db": ["autogroup:admin"]}, `
)

// The pack is the format's proof (0015): the parser that reads tests/*.yaml
// reads it, and its ports are exactly the admin ports.
func TestTheBaselinePack(t *testing.T) {
	pack, err := BaselineTests()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range pack {
		names = append(names, fmt.Sprintf("%s %s", c.Name, c.AllLabels))
		if c.Source != SourceBaseline {
			t.Errorf("%s: source %q", c.Name, c.Source)
		}
	}
	if want := []string{
		"baseline: admin ports [baseline-admin-ports source:baseline]",
		"baseline: wildcard sources [baseline-wildcard-sources source:baseline]",
		"baseline: Funnel [baseline-funnel source:baseline]",
	}; !slices.Equal(names, want) {
		t.Errorf("%q", names)
	}
	var ports []int
	for port := range 1 << 16 {
		if _, ok := AdminPort("tcp", port); ok {
			ports = append(ports, port)
		}
	}
	if !slices.Equal(pack[0].Ports, ports) {
		t.Errorf("the pack checks %v, and the admin ports are %v", pack[0].Ports, ports)
	}
}

// What only the pack may say is an error in a project's own tests, which
// says so. The pack's own rules hold too.
func TestPackOnlyFormat(t *testing.T) {
	test := func(rest string) []byte { return []byte("version: 1\ntests:\n  - {name: a, " + rest + "}\n") }
	for rest, want := range map[string]string{
		"from: x, to: y, port: [22], expect: deny": "a list of ports is only for tailsuite's own",
		"policy: no-funnel":                        "policy: is only for tailsuite's own",
	} {
		if _, err := ReadFile(test(rest), "tests/x.yaml"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", rest, err)
		}
	}
	for rest, want := range map[string]string{
		"policy: no-such-check":                              "want no-wildcard-source or no-funnel",
		"policy: no-funnel, expect: deny":                    "stands alone",
		"policy: no-funnel, port: 22":                        "stands alone",
		"from: x, to: y, port: [22, 22], expect: deny":       "each once",
		"from: x, to: y, port: [0], expect: deny":            "each once",
		"from: x, to: y, port: [], expect: deny":             "no port in the list",
		"to: y, port: [22], expect: deny":                    "needs from and to",
		"from: x, to: y, port: 22, expect: allow":            "expect: deny",
		"from: x, to: y, port: 22, expect: deny, ssh: root":  "expect: deny",
		"from: x, to: y, port: 22, expect: deny, probe: tcp": "expect: deny",
	} {
		if _, err := readFile(test(rest), "pack", SourceBaseline); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", rest, err)
		}
	}
	if ts, err := readFile(test("from: x, to: y, port: 22, expect: deny"), "pack", SourceBaseline); err != nil || !slices.Equal(ts[0].Ports, []int{22}) || ts[0].Port != 0 {
		t.Errorf("%+v %v", ts, err)
	}
}

// Every pair on every admin port is one path. A declared port keeps its own
// listener and probe, and any other gets a stand-in, which never reaches
// lab.yaml's loaded form.
func TestBaselineAdminPortPaths(t *testing.T) {
	p, _ := startup(t)
	before := fmt.Sprintf("%+v", p.Lab)
	b := planBaseline(t, p, Options{})
	if after := fmt.Sprintf("%+v", p.Lab); after != before {
		t.Errorf("planning changed lab.yaml's loaded form:\n%s\n%s", before, after)
	}
	c := check(t, b, "admin-ports")
	if len(c.Paths) != 4*3*7 || len(b.Paths) != len(c.Paths) {
		t.Fatalf("%d paths of %d", len(c.Paths), len(b.Paths))
	}
	expected := map[string]string{}
	for i, at := range c.Paths {
		path := b.Paths[at]
		if i > 0 && compareCells(b.Paths[c.Paths[i-1]].Cell, path.Cell) >= 0 {
			t.Errorf("paths out of order at %d", i)
		}
		if declared := path.To == "db" && path.Port == 5432; path.StandIn == declared || path.Probe != "tcp" || path.Protocol != "tcp" || path.Service == "" || path.From == path.To {
			t.Errorf("%+v", path)
		}
		if path.ExpectedBy != "" {
			expected[fmt.Sprintf("%s>%s:%d", path.From, path.To, path.Port)] = path.ExpectedBy
		}
		if left := path.From == "bobs-laptop"; left != (len(path.Needs.Refused) > 0) {
			t.Errorf("%s to %s: %v", path.From, path.To, path.Needs.Refused)
		}
	}
	if want := map[string]string{"server>db:5432": "the web tier reaches the database"}; !reflect.DeepEqual(expected, want) {
		t.Errorf("expected %v", expected)
	}

	// An HTTP listener on an admin port is probed as one. UDP isn't TCP.
	listen(p, "db", project.Listen{Proto: "http", Port: 9200}, project.Listen{Proto: "udp", Port: 6379})
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := BaselineTests()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range BuildBaseline(p, headscale.New(headscale.Config{}).Capabilities(), low, nil, pack).Paths {
		if path.To != "db" {
			continue
		}
		if declared := path.Port == 9200 || path.Port == 5432; path.StandIn == declared || (path.Probe == "http") != (path.Port == 9200) || path.Protocol != "tcp" {
			t.Errorf("%+v", path)
		}
	}
}

// Which of the project's own tests say a path is meant to be open.
func TestBaselineExpectedPaths(t *testing.T) {
	const allowDB = `{"grants": [{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["*"]}], ` + tags
	test := func(rest string) string { return "version: 1\ntests:\n  - {name: t, " + rest + "}\n" }
	for name, c := range map[string]struct {
		policy, tests string
		o             Options
		path, by      string
	}{
		"a test":                       {allowDB + `}`, test("from: tag:prod, to: db, port: 5432, expect: allow"), Options{}, "server>db:5432", "t"},
		"a test the profile skips":     {allowDB + `}`, test("from: server, to: db, port: 5432, expect: allow, labels: [slow]"), Options{Skip: []string{"slow"}}, "server>db:5432", "t"},
		"a policy test, no listener":   {allowDB + `"tests": [{"src": "tag:prod", "accept": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", "policy tests[0]: tag:prod → tag:db:6379"},
		"a deny":                       {allowDB + `}`, test("from: laptop, to: db, port: 5432, expect: deny"), Options{}, "laptop>db:5432", ""},
		"a policy test over UDP alone": {allowDB + `"tests": [{"src": "tag:prod", "proto": "udp", "accept": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", ""},
		"a test that pins a condition": {allowDB + `}`, test("from: server, to: db, port: 5432, expect: allow, when: {os: windows}"), Options{}, "server>db:5432", ""},
		"a policy test over both":      {allowDB + `"tests": [{"src": "tag:prod", "accept": ["tag:db:5432"]}]}`, noTests, Options{}, "server>db:5432", "policy tests[0]: tag:prod → tag:db:5432"},
		"a source as src and user":     {allowDB + `"tests": [{"src": "tag:prod", "user": "bob@example.com", "accept": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", ""},
		"accept, with an allow":        {allowDB + `"tests": [{"src": "tag:prod", "accept": ["tag:db:6379"], "allow": ["tag:db:80"]}]}`, noTests, Options{}, "server>db:6379", ""},
		"allow, with an accept":        {allowDB + `"tests": [{"src": "tag:prod", "accept": ["tag:db:80"], "allow": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", ""},
		"the older spellings alone":    {allowDB + `"tests": [{"user": "tag:prod", "allow": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", "policy tests[0]: tag:prod → tag:db:6379"},
		"a policy test of a ping":      {allowDB + `"tests": [{"src": "tag:prod", "proto": "icmp", "accept": ["tag:db:6379"]}]}`, noTests, Options{}, "server>db:6379", ""},
		"a ping":                       {allowDB + `}`, test("from: server, to: db, probe: icmp, expect: allow"), Options{}, "server>db:22", ""},
	} {
		b := planBaseline(t, writeProject(t, c.policy, c.tests), c.o)
		i := slices.IndexFunc(b.Paths, func(p BaselinePath) bool { return fmt.Sprintf("%s>%s:%d", p.From, p.To, p.Port) == c.path })
		if i < 0 {
			t.Errorf("%s: no path %s", name, c.path)
			continue
		}
		if got := b.Paths[i].ExpectedBy; got != c.by {
			t.Errorf("%s: %s expected by %q, want %q", name, c.path, got, c.by)
		}
	}
}

// A test over UDP expects the UDP path alone, on a port where TCP has a
// stand-in: whichever protocol the test names, or the port's one listener.
func TestBaselineExpectedByProtocol(t *testing.T) {
	grant := func(ip string) string {
		return `{"grants": [{"src": ["*"], "dst": ["tag:db"], "ip": [` + ip + `]}], ` + tags + `}`
	}
	for name, c := range map[string]struct {
		listen   []project.Listen
		probe    string
		policy   string
		tcp, udp string
	}{
		"the port's one listener, over UDP": {[]project.Listen{{Proto: "udp", Port: 6379}}, "", grant(`"udp:6379"`), "", "t"},
		"both listen, and the test is UDP":  {[]project.Listen{{Proto: "tcp", Port: 6379}, {Proto: "udp", Port: 6379}}, ", probe: udp", grant(`"udp:6379"`), "", "t"},
		"both listen, and the test is TCP":  {[]project.Listen{{Proto: "tcp", Port: 6379}, {Proto: "udp", Port: 6379}}, ", probe: tcp", grant(`"udp:6379"`), "t", ""},
	} {
		p := writeProject(t, c.policy, "version: 1\ntests:\n  - {name: t, from: server, to: db, port: 6379, expect: allow"+c.probe+"}\n")
		listen(p, "db", c.listen...)
		got := map[string]string{}
		for _, path := range planBaseline(t, p, Options{}).Paths {
			if path.From == "server" && path.To == "db" && path.Port == 6379 {
				got[path.Protocol] = path.ExpectedBy
				declared := slices.ContainsFunc(c.listen, func(l project.Listen) bool { return l.Transport() == path.Protocol })
				if path.StandIn == declared || path.Probe != path.Protocol {
					t.Errorf("%s: %+v", name, path)
				}
			}
		}
		if want := map[string]string{"tcp": c.tcp, "udp": c.udp}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// listen adds listeners to a device of a loaded project.
func listen(p *project.Project, device string, add ...project.Listen) {
	d := p.Lab.Devices[device]
	d.Listen = append(slices.Clone(d.Listen), add...)
	p.Lab.Devices[device] = d
}

// Which paths stand for a rule with a wildcard source, and why some
// have none.
func TestBaselineWildcardPaths(t *testing.T) {
	grant := func(dst, ip string) string {
		return `{` + tags + `"ipsets": {"ipset:office": ["add 192.0.2.0/24"]}, "hosts": {"far": "192.0.2.7"}, "grants": [{"src": ["*"], "dst": ["` + dst + `"], "ip": ["` + ip + `"]}, {"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["*"]}]}`
	}
	for name, c := range map[string]struct {
		policy  string
		targets []string
		cause   string
		reason  string
	}{
		// The lowest declared port, or else the lowest admin port.
		"everything":                   {grant("*", "*"), []string{"bobs-laptop:22", "db:5432", "laptop:22", "server:80"}, "", ""},
		"one declared port":            {grant("tag:db", "tcp:5432"), []string{"db:5432"}, "", ""},
		"an admin port, on a stand-in": {grant("tag:db", "6000-7000"), []string{"db:6379"}, "", ""},
		"a port nothing listens on":    {grant("tag:db", "tcp:8080"), nil, "no-listener", "listen: [{ tcp: 8080 }]"},
		// UDP only where lab.yaml declares a UDP listener: a TCP one, or a
		// stand-in, never speaks for it.
		"UDP":                           {grant("tag:db", "udp:53"), []string{"db:53/udp"}, "", ""},
		"UDP, on a TCP listener's port": {grant("tag:db", "udp:5432"), nil, "no-listener", "none of the UDP ports it opens on db; `listen: [{ udp: 5432 }]` under devices.db"},
		"UDP, on an admin port":         {grant("tag:db", "udp:6379"), nil, "no-listener", "`listen: [{ udp: 6379 }]`"},
		"every UDP port":                {grant("tag:db", "udp:*"), []string{"db:53/udp"}, "", ""},
		"TCP, on a UDP listener's port": {grant("tag:db", "tcp:53"), nil, "no-listener", "none of the TCP ports it opens on db; `listen: [{ tcp: 53 }]`"},
		"either, on a UDP listener's":   {grant("tag:db", "53"), []string{"db:53/udp"}, "", ""},
		"TCP nobody hears, and UDP":     {grant("tag:db", `tcp:8080", "udp:53`), []string{"db:53/udp"}, "", ""},
		"TCP on a stand-in, before UDP": {grant("tag:db", `udp:53", "tcp:6379`), []string{"db:6379"}, "", ""},
		"neither heard":                 {grant("tag:db", `udp:54", "tcp:8080`), nil, "no-listener", "none of the ports it opens on db; `listen: [{ tcp: 8080 }]`"},
		"pings":                         {grant("tag:db", "icmp:*"), nil, "no-probe", "opens only pings on db, and a ping can't show"},
		"pings, by number":              {grant("tag:db", "1:*"), nil, "no-probe", "opens only pings on db"},
		"pings, and one with no probe":  {grant("tag:db", `sctp:*", "icmp:*`), nil, "no-probe", "opens no TCP or UDP port on db, and tailsuite has no probe for sctp"},
		"a protocol by number alone":    {grant("tag:db", "16:*"), nil, "no-probe", "tailsuite has no probe for protocol 16"},
		"pings, and UDP":                {grant("tag:db", `icmp:*", "udp:53`), []string{"db:53/udp"}, "", ""},
		"an IP set":                     {grant("ipset:office", "*"), nil, "no-device", "match one of its destinations"},
		"a host outside the lab":        {grant("far", "*"), nil, "no-device", "match one of its destinations"},
		"the source's own devices":      {grant("autogroup:self", "*"), nil, "no-device", "autogroup:self is each person's own devices"},
		"a tag no device has":           {strings.Replace(grant("tag:none", "*"), `"tagOwners": {`, `"tagOwners": {"tag:none": ["autogroup:admin"], `, 1), nil, "no-device", "match one of its destinations"},
		"a port it can't read":          {strings.Replace(grant("tag:db", "tcp:5432"), `"tcp:5432"`, `"tcp:5432", "http"`, 1), []string{"db:5432"}, "ports", "can't read every port"},
		"a null source":                 {strings.Replace(grant("tag:db", "tcp:5432"), `["*"]`, `null`, 1), nil, "null", "null"},
	} {
		p := writeProject(t, c.policy, noTests)
		listen(p, "db", project.Listen{Proto: "udp", Port: 53})
		// What the engine takes isn't the question here: plan with no lowering.
		pack, err := BaselineTests()
		if err != nil {
			t.Fatal(err)
		}
		b := BuildBaseline(p, headscale.New(headscale.Config{}).Capabilities(), engine.Lowering{Engine: headscale.Name}, nil, pack)
		w := check(t, b, "wildcard-sources")
		if len(w.Rules) != 1 || w.Rules[0].Rule != "/grants/0" || w.Unreadable != "" {
			t.Errorf("%s: %+v", name, w)
			continue
		}
		var got []string
		for _, target := range w.Rules[0].Targets {
			at := fmt.Sprintf("%s:%d", target.To, target.Port)
			if target.Protocol != "tcp" {
				at += "/" + target.Protocol
			}
			got = append(got, at)
			var from []string
			for _, at := range target.Paths {
				path := b.Paths[at]
				if path.To != target.To || path.Port != target.Port || path.Protocol != target.Protocol || path.StandIn && path.Protocol != "tcp" {
					t.Errorf("%s: a path to %s:%d stands for %s:%d", name, path.To, path.Port, target.To, target.Port)
				}
				from = append(from, path.From)
			}
			if len(from) != 3 || slices.Contains(from, target.To) {
				t.Errorf("%s: %s is tried from %v", name, target.To, from)
			}
		}
		if r := w.Rules[0]; !slices.Equal(got, c.targets) || r.Cause != c.cause || !strings.Contains(r.Reason, c.reason) || (r.Reason == "") != (c.reason == "") {
			t.Errorf("%s: %v %q %q", name, got, r.Cause, r.Reason)
		}
	}

	if w := check(t, planBaseline(t, writeProject(t, `{`+tags+`"grants": [{"src": ["tag:prod"], "dst": ["*"], "ip": ["*"]}]}`, noTests), Options{}), "wildcard-sources"); len(w.Rules) != 0 || w.Unreadable != "" {
		t.Errorf("no such rule: %+v", w)
	}
}

// A range covers every device it holds, pinned or not, and one it only may
// hold keeps the rule from ever being clean. Only server is pinned.
func TestBaselineReachesEveryDeviceInARange(t *testing.T) {
	plan := func(dst string) (BaselineRule, *Baseline) {
		t.Helper()
		p := writeProject(t, `{`+tags+`"grants": [{"src": ["*"], "dst": ["`+dst+`"], "ip": ["*"]}]}`, "version: 1\ntests:\n"+
			"  - { name: meant, from: laptop, to: 100.64.0.0/24, port: 80, expect: allow }\n")
		i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == "server" })
		p.Tailnet.Devices[i].IPv4 = "100.64.0.10"
		b := planBaseline(t, p, Options{})
		w := check(t, b, "wildcard-sources")
		if len(w.Rules) != 1 {
			t.Fatalf("%s: %+v", dst, w)
		}
		return w.Rules[0], b
	}
	targets := func(r BaselineRule) string {
		var to []string
		for _, target := range r.Targets {
			to = append(to, target.To)
		}
		return strings.Join(to, " ")
	}
	for _, dst := range []string{"*", "100.64.0.0/10"} {
		if r, _ := plan(dst); targets(r) != "bobs-laptop db laptop server" || r.Cause != "" {
			t.Errorf("%s: tried on %q, %q %q; want every device, and nothing left over", dst, targets(r), r.Cause, r.Reason)
		}
	}
	// headscale's copy can't have a grant to every address, and the check says so.
	if r, _ := plan("0.0.0.0/0"); targets(r) != "" || r.LeftOutCause != CauseUnclearName || !strings.Contains(r.LeftOut, "it names 0.0.0.0/0, every address there is") {
		t.Errorf("0.0.0.0/0: tried on %q, left out for %q %q", targets(r), r.LeftOutCause, r.LeftOut)
	}
	r, b := plan("100.64.0.0/24")
	if targets(r) != "server" || r.Cause != "no-device" || !strings.Contains(r.Reason, "it names 100.64.0.0/24 as a destination, and tailsuite can't tell whether that's bobs-laptop") {
		t.Errorf("a shorter range: tried on %q, %q %q", targets(r), r.Cause, r.Reason)
	}
	// The test in the project means only what it surely names to be open.
	meant := ""
	for _, path := range b.Paths {
		if path.ExpectedBy != "" {
			meant += path.From + ">" + path.To + " "
		}
	}
	if meant != "laptop>server " {
		t.Errorf("expected open: %q, want laptop to server alone", meant)
	}
	if r, _ := plan("user:*@example.com"); targets(r) != "" || r.Cause != "no-device" || !strings.Contains(r.Reason, "the tailnet's members in that domain") {
		t.Errorf("a domain: tried on %q, %q %q", targets(r), r.Cause, r.Reason)
	}
}

// The pack is chosen by label and by name with the project's tests, and a
// narrowed run leaves it out.
func TestBaselineLabels(t *testing.T) {
	all := []string{"admin-ports", "wildcard-sources", "funnel"}
	for name, c := range map[string]struct {
		o    Options
		runs []string
		skip string
	}{
		"a whole run":           {Options{}, all, ""},
		"--skip the pack":       {Options{Skip: []string{"source:baseline"}}, nil, "skip source:baseline"},
		"--skip one check":      {Options{Skip: []string{"baseline-funnel"}}, all[:2], "skip baseline-funnel"},
		"--only the pack":       {Options{Only: []string{"source:baseline"}}, all, ""},
		"--only a user's label": {Options{Only: []string{"smoke"}}, nil, "only smoke"},
		"--run a test":          {Options{Run: "web"}, nil, "--run web"},
		"--run one check":       {Options{Run: "baseline: Funnel"}, all[2:], "--run baseline: Funnel"},
		"the page's one test":   {Options{Test: "laptops can't reach the database"}, nil, "test laptops can't reach the database"},
	} {
		p, _ := startup(t)
		b := planBaseline(t, p, c.o)
		var runs []string
		for _, k := range b.Checks {
			if k.Skipped == "" {
				runs = append(runs, k.Check)
			} else if k.Skipped != c.skip || k.SkippedBy == nil {
				t.Errorf("%s: %s skipped %q", name, k.Check, k.Skipped)
			}
		}
		if !slices.Equal(runs, c.runs) || len(b.Checks) != 3 {
			t.Errorf("%s: runs %v of %d", name, runs, len(b.Checks))
		}
		if probes := slices.Contains(runs, "admin-ports") || slices.Contains(runs, "wildcard-sources"); probes != (len(b.Paths) > 0) {
			t.Errorf("%s: %d paths", name, len(b.Paths))
		}
	}

	// Selecting keeps the tests' own marks, warns of no label that only the
	// pack has, and refuses a test that takes a check's name.
	tests := build(t)
	if _, warnings, err := SelectAll(tests, Options{Only: []string{"source:baseline"}, Skip: []string{"baseline-funnel"}}); err != nil || len(warnings) != 0 {
		t.Errorf("%v %v", warnings, err)
	}
	for _, pt := range tests {
		if pt.Skipped != "only source:baseline" {
			t.Errorf("%s: %q", pt.Name, pt.Skipped)
		}
	}
	tests[0].Name = "baseline: Funnel"
	if _, _, err := SelectAll(tests, Options{}); err == nil || !strings.Contains(err.Error(), "the name is taken") {
		t.Errorf("a test with a check's name: %v", err)
	}
}

func TestFindingsInAProfile(t *testing.T) {
	lab := func(findings string) (project.Lab, error) {
		return project.ReadLab(strings.NewReader("version: 1\nprofiles:\n  pr: {findings: " + findings + "}\n"))
	}
	l, err := lab("fail")
	if err != nil {
		t.Fatal(err)
	}
	for profile, want := range map[string]string{"pr": "fail", "": "report"} {
		if o, err := Resolve(l, Options{Profile: profile}); err != nil || o.Findings != want || o.Strict {
			t.Errorf("profile %q: %+v %v", profile, o, err)
		}
	}
	if _, err := lab("warn"); err == nil || !strings.Contains(err.Error(), "want report or fail") {
		t.Errorf("%v", err)
	}
}
