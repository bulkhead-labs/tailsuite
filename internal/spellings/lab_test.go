package spellings

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// The lab every policy is read against. Each device listens on TCP 22.
func lab(f *policy.File, unpinned bool) *project.Project {
	tailnet := model.Tailnet{
		Policy: f,
		Users: []model.User{
			{Login: "alice@example.com", Roles: []string{"admin"}},
			{Login: "bob@example.com", Roles: []string{"member"}},
		},
		Devices: []model.Device{
			{Name: "db", Tags: []string{"tag:db"}, IPv4: "100.64.0.11"},
			{Name: "laptop", User: "alice@example.com", IPv4: "100.64.0.1"},
			{Name: "phone", User: "bob@example.com", IPv4: "100.64.0.2"},
			{Name: "server", Tags: []string{"tag:prod"}, IPv4: "100.64.0.10"},
			{Name: "tablet", User: "alice@example.com", IPv4: "100.64.0.3"},
		},
	}
	l := project.Lab{Version: project.LabVersion, Devices: map[string]project.LabDevice{}}
	for i, d := range tailnet.Devices {
		if unpinned {
			tailnet.Devices[i].IPv4 = ""
		}
		l.Devices[d.Name] = project.LabDevice{Listen: []project.Listen{{Proto: "tcp", Port: 22}}}
	}
	return &project.Project{Dir: "spellings", Tailnet: tailnet, Lab: l}
}

// internet is behind db, an exit node that's on.
const internet = model.Internet

// withExit is the same lab with that exit node.
func withExit(p *project.Project) *project.Project {
	p.Tailnet.Devices[0].ExitNode = true
	p.Tailnet.Devices[0].Routes = model.Routes{Enabled: []netip.Prefix{model.ExitRoute}}
	db := p.Lab.Devices["db"]
	db.ExitNode = true
	p.Lab.Devices["db"] = db
	return p
}

// machine is on a LAN, behind db, whose route to it is on.
const machine = "printer"

// withLAN is the same lab with that LAN. The machine listens on TCP 22 too.
func withLAN(p *project.Project) *project.Project {
	office := netip.MustParsePrefix("10.20.0.0/24")
	p.Tailnet.LANs = []model.LAN{{Name: "office", Range: office, Router: "db", Machines: []model.Machine{{Name: machine, IP: netip.MustParseAddr("10.20.0.15")}}}}
	p.Tailnet.Devices[0].Routes = model.Routes{Advertised: []netip.Prefix{office}, Enabled: []netip.Prefix{office}}
	p.Lab.LANs = map[string]project.LabLAN{"office": {Range: office.String(), Router: "db", Hosts: map[string]project.LabHost{
		machine: {IP: "10.20.0.15", Listen: []project.Listen{{Proto: "tcp", Port: 22}}}}}}
	return p
}

// withServers is the same lab with Tailscale's SSH server on each device, in
// place of the listener.
func withServers(p *project.Project) *project.Project {
	out := *p
	out.Tailnet.Devices = slices.Clone(p.Tailnet.Devices)
	out.Lab.Devices = map[string]project.LabDevice{}
	for i, d := range out.Tailnet.Devices {
		out.Tailnet.Devices[i].SSH = true
		out.Lab.Devices[d.Name] = project.LabDevice{SSH: true}
	}
	return &out
}

// sections are what a part's policy gets when it has none of its own.
var sections = map[string]string{
	"tagOwners": `{"tag:prod": [], "tag:db": []}`,
	"groups":    `{"group:eng": ["alice@example.com"], "group:ops": ["bob@example.com"]}`,
	"hosts":     `{"web": "100.64.0.10", "lap": "100.64.0.1", "far": "192.0.2.1"}`,
	"grants":    `[]`,
	"ssh":       everyLogin,
}

// everyLogin lets each source of a part log in as root to where its path goes,
// so a login there depends on the path alone.
const everyLogin = `[
	{"action": "accept", "src": ["alice@example.com", "bob@example.com", "tag:db"], "dst": ["tag:prod"], "users": ["root"]},
	{"action": "accept", "src": ["alice@example.com"], "dst": ["alice@example.com"], "users": ["root"]}]`

// anotherRule opens nothing a test looks at. With no rule left but the odd one,
// an engine would refuse the run whatever its text said, and hide how it's read.
const anotherRule = `{"src": ["tag:db"], "dst": ["tag:db"], "ip": ["tcp:9"]}`

// whole makes a policy of a part's: the sections it names must exist.
func whole(t *testing.T, part string) []byte {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal([]byte(part), &p); err != nil {
		t.Fatalf("%v in %s", err, part)
	}
	for name, section := range sections {
		if _, ok := p[name]; !ok {
			p[name] = json.RawMessage(section)
		}
	}
	var grants []json.RawMessage
	if err := json.Unmarshal(p["grants"], &grants); err != nil {
		t.Fatalf("%v in %s", err, part)
	}
	var err error
	if p["grants"], err = json.Marshal(append(grants, json.RawMessage(anotherRule))); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
