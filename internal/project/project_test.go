package project

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
)

func TestLoadStartup(t *testing.T) {
	p, err := Load("testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range p.Tailnet.Devices {
		names = append(names, d.Name)
		if d.Origin != model.Declared {
			t.Errorf("%s: origin %s", d.Name, d.Origin)
		}
	}
	if !slices.Equal(names, []string{"db", "laptop", "server"}) {
		t.Errorf("devices %v, want sorted db, laptop, server", names)
	}
	db, _ := p.Tailnet.Device("db")
	if !slices.Equal(db.Tags, []string{"tag:db", "tag:prod"}) || db.IPv4 != "100.64.0.10" || db.OS != "linux" {
		t.Errorf("db = %+v", db)
	}
	laptop, _ := p.Tailnet.Device("laptop")
	if laptop.User != "alice@example.com" || len(laptop.Tags) != 0 {
		t.Errorf("laptop = %+v", laptop)
	}
	if got := p.Lab.Devices["server"].Listen; len(got) != 1 || got[0] != (Listen{Proto: "http", Port: 80}) {
		t.Errorf("server listens on %+v", got)
	}
	if p.Lab.Profiles["nightly"].Unproven != "fail" {
		t.Errorf("profiles = %+v", p.Lab.Profiles)
	}
	if p.Tailnet.Policy == nil || len(p.Tailnet.Policy.Policy.Grants) != 2 || len(p.Tailnet.Policy.Unknown) != 0 {
		t.Errorf("policy didn't load as written")
	}
}

func TestModelJSON(t *testing.T) {
	p, err := Load("testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := p.Tailnet.WriteFile(dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".tailsuite", "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schemaVersion"] != float64(model.SchemaVersion) {
		t.Errorf("schemaVersion = %v", doc["schemaVersion"])
	}
	for _, k := range []string{"devices", "policy", "unknownPolicyKeys"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("model.json has no %s", k)
		}
	}
	// Keys sorted: devices' fields come out in alphabetical order.
	i, j := strings.Index(string(b), `"name"`), strings.Index(string(b), `"origin"`)
	if i < 0 || j < 0 || i > j {
		t.Error("model.json's keys aren't sorted")
	}
	// The same project writes the same bytes.
	again := t.TempDir()
	if err := p.Tailnet.WriteFile(again); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(filepath.Join(again, ".tailsuite", "model.json"))
	if string(b) != string(b2) {
		t.Error("model.json isn't deterministic")
	}
}

// project copies the startup project to a temp folder, with files
// replaced or removed (an empty value removes one).
func project(t *testing.T, replace map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{PolicyFile, LabFile, TFVarsFile} {
		b, err := os.ReadFile(filepath.Join("testdata/startup", f))
		if err != nil {
			t.Fatal(err)
		}
		if r, ok := replace[f]; ok {
			if r == "" {
				continue
			}
			b = []byte(r)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadChecks(t *testing.T) {
	cases := map[string]struct {
		replace map[string]string
		want    string
	}{
		"a device in tofu/ that lab.yaml lacks": {
			map[string]string{TFVarsFile: `devices = { ghost = { tags = ["tag:prod"] } }`}, "device ghost isn't in lab.yaml"},
		"a device with neither user nor tags": {
			map[string]string{TFVarsFile: ""}, "device server has neither a user nor tags"},
		"a tag that isn't one": {
			map[string]string{TFVarsFile: `devices = { server = { tags = ["prod"] }, db = { tags = ["tag:db"] } }`}, `"prod" isn't a tag`},
		"a device name that isn't a MagicDNS label": {
			map[string]string{LabFile: "version: 1\ndevices:\n  Web_1: { user: alice@example.com }\n"}, `device "Web_1"`},
		"a repeated device": {
			map[string]string{LabFile: "version: 1\ndevices:\n  web: { user: a@example.com }\n  web: { user: b@example.com }\n"}, "already defined"},
		"a key lab.yaml doesn't have": {
			map[string]string{LabFile: "version: 1\ndevicez: {}\n"}, "devicez"},
		"another lab.yaml version": {
			map[string]string{LabFile: "version: 2\n"}, "version 2"},
		"a listener the agent can't serve yet": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ postgres: 5432 }] }\n", TFVarsFile: ""}, "listen postgres isn't supported yet (#145); want one of tcp, http, udp"},
		"an https listener": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ https: 443 }] }\n", TFVarsFile: ""}, "listen https isn't supported yet (#145)"},
		"a listener on a protocol no one brings": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ sctp: 80 }] }\n", TFVarsFile: ""}, "listen sctp; want one of tcp, http, udp"},
		"a listener for pings": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ icmp: 0 }] }\n", TFVarsFile: ""}, "every device answers pings"},
		"two TCP listeners on one port": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ tcp: 80 }, { udp: 80 }, { http: 80 }] }\n", TFVarsFile: ""}, "two listeners on port 80, both over TCP"},
		"two UDP listeners on one port": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ udp: 53 }, { udp: 53 }] }\n", TFVarsFile: ""}, "two listeners on port 53, both over UDP"},
		"a UDP port out of range": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, listen: [{ udp: 65536 }] }\n", TFVarsFile: ""}, "listen udp port 65536 out of range"},
		"a TCP listener where the SSH server is": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, ssh: true, listen: [{ udp: 22 }, { tcp: 22 }] }\n", TFVarsFile: ""}, "device db: listen tcp on port 22, where its SSH server already listens"},
		"an HTTP listener where the SSH server is": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, ssh: true, listen: [{ http: 22 }] }\n", TFVarsFile: ""}, "device db: listen http on port 22, where its SSH server already listens"},
		"an SSH server that isn't true or false": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, ssh: 22 }\n", TFVarsFile: ""}, "cannot unmarshal !!int `22` into bool"},
		"an address outside Tailscale's range": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com, ip: 192.0.2.1 }\n", TFVarsFile: ""}, "100.64.0.0/10"},
		"an unknown engine": {
			map[string]string{LabFile: "version: 1\ndevices: {}\nprofiles:\n  pr: { engine: netbird }\n", TFVarsFile: ""}, `engine "netbird"`},
		"a second YAML document": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: a@example.com }\n---\nbogus: 1\n", TFVarsFile: ""}, "more than one YAML document"},
		"a login that isn't one": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: \"@\" }\n", TFVarsFile: ""}, "isn't a login"},
		"a login shaped like a tag": {
			map[string]string{LabFile: "version: 1\ndevices:\n  db: { user: \"tag:a@b\" }\n", TFVarsFile: ""}, "isn't a login"},
		"a role twice": {
			map[string]string{LabFile: "version: 1\ndevices: {}\nusers:\n  alice@example.com: { roles: [admin, admin] }\n", TFVarsFile: ""}, "role admin twice"},
		"an unknown role": {
			map[string]string{LabFile: "version: 1\ndevices: {}\nusers:\n  alice@example.com: { roles: [wizard] }\n", TFVarsFile: ""}, `role "wizard"`},
		"a tag with a space": {
			map[string]string{TFVarsFile: `devices = { server = { tags = ["tag:a b"] }, db = { tags = ["tag:db"] } }`}, `"tag:a b" isn't a tag`},
		"a tag twice": {
			map[string]string{TFVarsFile: `devices = { server = { tags = ["tag:prod", "tag:prod"] }, db = { tags = ["tag:db"] } }`}, "tag:prod twice"},
		"an up key lab.yaml doesn't have": {
			map[string]string{LabFile: "version: 1\ndevices: {}\nup: { detached: true }\n", TFVarsFile: ""}, "detached"},
		"no policy": {
			map[string]string{PolicyFile: ""}, "policy.hujson"},
		"a policy that isn't HuJSON": {
			map[string]string{PolicyFile: "{"}, "policy.hujson"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(project(t, c.replace))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Load = %v, want an error containing %q", err, c.want)
			}
		})
	}
}

// A tfvars file holds literal values only, and sets only what
// tailsuite.tf declares (0014).
func TestTFVars(t *testing.T) {
	bad := map[string]string{
		"a function call":          `devices = { server = { tags = upper(["tag:prod"]) } }`,
		"a variable reference":     `devices = { server = { tags = var.tags } }`,
		"another variable":         `devices = {}` + "\n" + `policy_file = "../other.hujson"`,
		"a value the module lacks": `devices = { server = { tags = ["tag:prod"], dns = ["192.0.2.53"] } }`,
		"tags that aren't a list":  `devices = { server = { tags = "tag:prod" } }`,
		"routes that aren't":       `devices = { server = { routes = "10.20.0.0/24" } }`,
		"interpolation":            `devices = { server = { tags = ["tag:${"prod"}"] } }`,
		"a for expression":         `devices = { server = { tags = [for x in ["prod"] : "tag:${x}"] } }`,
		"a conditional":            `devices = { server = { tags = true ? ["tag:a"] : ["tag:b"] } }`,
		"a computed key":           `devices = { ("ser${"ver"}") = { tags = ["tag:prod"] } }`,
		"a device twice":           `devices = { db = { tags = ["tag:a"] }, db = { tags = ["tag:b"] } }`,
		"tags twice":               `devices = { db = { tags = ["tag:a"], tags = ["tag:b"] } }`,
		"not HCL":                  `devices = {`,
	}
	for name, src := range bad {
		if _, err := ReadTFVars([]byte(src), "tailnet.auto.tfvars"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	vars, err := ReadTFVars([]byte("# comment\ndevices = {\n  db = { tags = [\"tag:db\"] }\n}\n"), "tailnet.auto.tfvars")
	if err != nil || !slices.Equal(vars.Devices["db"].Tags, []string{"tag:db"}) {
		t.Errorf("a plain file: %+v, %v", vars, err)
	}
}

func TestPolicyUnknownKeysDontFailALoad(t *testing.T) {
	p, err := Load(project(t, map[string]string{PolicyFile: `{"grants": [], "futureSection": {}}`}))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Tailnet.Policy.Unknown) != 1 {
		t.Errorf("unknown = %+v", p.Tailnet.Policy.Unknown)
	}
}

func TestUsers(t *testing.T) {
	dir := project(t, map[string]string{LabFile: `version: 1
devices:
  laptop: { user: alice@example.com }
  server: {}
  db: {}
users:
  alice@example.com: { roles: [admin] }
  carol@example.com: { roles: [auditor, it-admin] }
`})
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range p.Tailnet.Users {
		got = append(got, u.Login+":"+strings.Join(u.Roles, ","))
	}
	if want := []string{"alice@example.com:admin", "carol@example.com:auditor,it-admin"}; !slices.Equal(got, want) {
		t.Errorf("users %v, want %v", got, want)
	}
}

func TestModelJSONKeepsNumbers(t *testing.T) {
	dir := project(t, map[string]string{PolicyFile: `{"tests": [{"src": "tag:a", "accept": ["tag:b:1"], "srcPostureAttrs": {"custom:n": 9007199254740993}}]}`})
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Tailnet.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "9007199254740993") {
		t.Error("model.json changed a large number")
	}
}

func TestLabUpDefaults(t *testing.T) {
	lab, err := ReadLab(strings.NewReader("version: 1\ndevices: {}\nup: { detach: true, clean: true }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !lab.Up.Detach || !lab.Up.Clean {
		t.Errorf("up = %+v", lab.Up)
	}
}

// ssh: true reaches the model, and only an OS whose client has an SSH server can
// have it.
func TestLabSSH(t *testing.T) {
	const lab = "version: 1\ndevices:\n  server: { ssh: true, os: %s }\n  db: { ssh: false }\n  laptop: { user: alice@example.com }\n"
	for name, runs := range map[string]bool{"linux": true, "macos": true, `""`: true, "windows": false, "ios": false, "android": false} {
		p, err := Load(project(t, map[string]string{LabFile: fmt.Sprintf(lab, name)}))
		if !runs {
			if err == nil || !strings.Contains(err.Error(), "device server: ssh: true, and Tailscale has no SSH server for "+name) {
				t.Errorf("os %s: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("os %s: %v", name, err)
			continue
		}
		for _, d := range p.Tailnet.Devices {
			if d.SSH != (d.Name == "server") {
				t.Errorf("os %s: %s runs an SSH server: %t", name, d.Name, d.SSH)
			}
		}
	}
}

// A device's SSH server is what listens on its TCP 22, beside what listen:
// declares.
func TestSSHServerIsPort22(t *testing.T) {
	lab, err := readLabBytes([]byte("version: 1\ndevices:\n  server: { ssh: true }\n  dns: { ssh: true, listen: [{ udp: 22 }, { tcp: 53 }] }\n  db: { listen: [{ tcp: 22 }] }\n  laptop: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	server := Listen{Proto: "ssh", Port: 22}
	for name, want := range map[string][]Listen{
		"server": {server},
		"dns":    {{Proto: "udp", Port: 22}, {Proto: "tcp", Port: 53}, server},
		"db":     {{Proto: "tcp", Port: 22}},
		"laptop": nil,
	} {
		if got := lab.Devices[name].Listeners(); !slices.Equal(got, want) {
			t.Errorf("%s: listeners %v, want %v", name, got, want)
		}
		// The agent opens these, and never the SSH server's port.
		if got := lab.Devices[name].Listen; slices.Contains(got, server) {
			t.Errorf("%s: listen: has the SSH server: %v", name, got)
		}
	}
	if got := server.Transport(); got != "tcp" {
		t.Errorf("the SSH server is over %s", got)
	}
}

// One port can have a listener on each transport, as a DNS server does.
func TestListenersByTransport(t *testing.T) {
	lab, err := readLabBytes([]byte("version: 1\ndevices:\n  dns:\n    listen: [{ udp: 53 }, { tcp: 53 }, { http: 80 }, { udp: 80 }]\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range lab.Devices["dns"].Listen {
		got = append(got, l.Proto+" over "+l.Transport())
	}
	if want := []string{"udp over udp", "tcp over tcp", "http over tcp", "udp over udp"}; !slices.Equal(got, want) {
		t.Errorf("listeners %v, want %v", got, want)
	}
}
