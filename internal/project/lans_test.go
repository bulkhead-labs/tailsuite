package project

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
)

const office = `version: 1
devices:
  laptop: { user: alice@example.com }
  office-router: { os: linux, ssh: true, routes: [10.20.0.0/24, 10.0.0.0/8] }
lans:
  office:
    range: 10.20.0.0/24
    router: office-router
    hosts:
      printer: { ip: 10.20.0.15, listen: [{ tcp: 9100 }, { udp: 161 }] }
      nas: { ip: 10.20.0.16 }
  annex: { range: "2001:db8:20::/64", router: six, hosts: { camera: { ip: "2001:db8:20::15" } } }
`

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// A project says which ranges a device advertises, which of them tofu/ turns on,
// and what's behind it.
func TestLANs(t *testing.T) {
	p, err := Load(project(t, map[string]string{
		LabFile: strings.Replace(office, "lans:", "  six: { user: bob@example.com, routes: [\"2001:db8:20::/64\"] }\nlans:", 1),
		TFVarsFile: `devices = {
  office-router = { tags = ["tag:router"], routes = ["10.20.0.0/24", "192.168.7.0/24", "0.0.0.0/0", "::/0"] }
  six           = { routes = ["2001:DB8:20::/64"] }
}
`}))
	if err != nil {
		t.Fatal(err)
	}
	router, _ := p.Tailnet.Device("office-router")
	if got, want := router.Routes.Advertised, prefixes("10.0.0.0/8", "10.20.0.0/24"); !slices.Equal(got, want) {
		t.Errorf("office-router advertises %v, want %v", got, want)
	}
	// 10.0.0.0/8 isn't on, though it holds a range that is, and nor is a range
	// that only tofu/ has.
	if got, want := router.Routes.On(), prefixes("10.20.0.0/24"); !slices.Equal(got, want) {
		t.Errorf("office-router's routes that are on: %v, want %v", got, want)
	}
	if six, _ := p.Tailnet.Device("six"); !slices.Equal(six.Routes.On(), prefixes("2001:db8:20::/64")) || len(six.Tags) != 0 {
		t.Errorf("six = %+v; want its IPv6 route on, and no tags", six)
	}
	if len(p.Tailnet.LANs) != 2 || p.Tailnet.LANs[0].Name != "annex" {
		t.Fatalf("LANs = %+v", p.Tailnet.LANs)
	}
	lan := p.Tailnet.LANs[1]
	want := []model.Machine{{Name: "nas", IP: netip.MustParseAddr("10.20.0.16")}, {Name: "printer", IP: netip.MustParseAddr("10.20.0.15")}}
	if lan.Router != "office-router" || lan.Range != netip.MustParsePrefix("10.20.0.0/24") || !slices.Equal(lan.Machines, want) || lan.Origin != model.Declared {
		t.Errorf("the office = %+v", lan)
	}
	if m, on, ok := p.Tailnet.Machine("printer"); !ok || m.IP.String() != "10.20.0.15" || on.Name != "office" {
		t.Errorf("Machine(printer) = %+v on %s, %v", m, on.Name, ok)
	}
	if _, ok := p.Tailnet.Device("printer"); ok {
		t.Error("printer is a device")
	}
	if got := p.Lab.Listeners("printer"); !slices.Equal(got, []Listen{{"tcp", 9100}, {"udp", 161}}) {
		t.Errorf("printer's listeners = %v", got)
	}
	// Its router is a device, and an SSH server besides.
	if got := p.Lab.Listeners("office-router"); !router.SSH || !slices.Equal(got, []Listen{{"ssh", 22}}) {
		t.Errorf("office-router's listeners = %v, and its SSH server %v", got, router.SSH)
	}
	if a, b := p.Lab.ListenField("printer"), p.Lab.ListenField("laptop"); a != "lans.office.hosts.printer" || b != "devices.laptop" {
		t.Errorf("ListenField = %s, %s", a, b)
	}
	routes := p.Tailnet.RoutesTo(netip.MustParseAddr("10.20.0.15"), true)
	if fmt.Sprint(routes) != "[{office-router 10.20.0.0/24} {office-router 10.0.0.0/8}]" {
		t.Errorf("routes to printer, the narrowest first = %v", routes)
	}
	// Each route that only tofu/ has is a warning: exit routes and another
	// office are production's, and right there.
	for i, want := range []string{"0.0.0.0/0 for office-router, which makes it an exit node", "turns on 192.168.7.0/24 for office-router, and lab.yaml doesn't say", "::/0 for office-router, which makes it an exit node"} {
		if len(p.Warnings) != 3 || !strings.Contains(p.Warnings[i], want) {
			t.Fatalf("warnings = %q, want one with %q", p.Warnings, want)
		}
	}
}

// Every problem with a route or a LAN is reported at once, with its fix.
func TestLANProblems(t *testing.T) {
	const lan = "version: 1\ndevices:\n  office-router: { user: a@example.com, routes: [10.20.0.0/24] }\n  depot-router: { user: a@example.com, routes: [10.30.0.0/16] }\nlans:\n"
	in := func(office string) string { return lan + "  office: { " + office + " }\n" }
	routes := func(list string) string {
		return "version: 1\ndevices:\n  office-router: { user: a@example.com, routes: [" + list + "] }\n"
	}
	cases := map[string]struct {
		lab  string
		want []string
	}{
		"host bits":               {routes("10.20.0.5/24"), []string{"device office-router: route 10.20.0.5/24 isn't the first address of its range; write 10.20.0.0/24"}},
		"an address":              {routes("10.20.0.5"), []string{`route "10.20.0.5" isn't written as a route is, such as 10.20.0.0/24`}},
		"an IPv4 address in IPv6": {routes(`"::ffff:10.20.0.0/120"`), []string{"isn't written as a route is"}},
		"exit routes":             {routes(`0.0.0.0/0, "::/0"`), []string{"route 0.0.0.0/0 makes it an exit node; write `exit_node: true` in its place", "route ::/0 makes it an exit node"}},
		"a route twice":           {routes("10.20.0.0/24, 10.20.0.0/24"), []string{"route 10.20.0.0/24 twice; keep one"}},
		"ranges no route leads to": {routes(`100.64.8.0/24, "fd7a:115c:a1e0:1::/64", 127.0.0.0/8, 169.254.1.0/24, "fe80::/64", 224.0.0.0/24, "ff02::/16", 192.0.2.0/24, 100.0.0.0/8`), []string{
			"route 100.64.8.0/24 is among the addresses Tailscale gives devices, and the lab's own devices have theirs there. The lab can't build a route there; leave it out of lab.yaml", "route fd7a:115c:a1e0:1::/64 is among the addresses Tailscale",
			"route 127.0.0.0/8 is among loopback", "route 169.254.1.0/24 is among link-local", "route fe80::/64 is among link-local", "route 224.0.0.0/24 is among multicast", "route ff02::/16 is among multicast",
			"route 192.0.2.0/24 has 192.0.2.77/32 in it, the address tailsuite uses", "route 100.0.0.0/8 has 100.64.0.0/10 in it, the addresses Tailscale gives devices",
		}},
		"a 4via6 route, and one that isn't in it": {routes(`"fd7a:115c:a1e0:b1a:0:7:a14:0/120", "fd7a:115c:a1e0:b1b::/64"`), []string{
			"route fd7a:115c:a1e0:b1a:0:7:a14:0/120 is among Tailscale's 4via6 addresses, each of which stands for an IPv4 one behind a router. The lab can't build a route there; leave it out of lab.yaml",
			"route fd7a:115c:a1e0:b1b::/64 is among the addresses Tailscale gives devices"}},
		// Written right, these would still not load, so the message says that.
		"host bits where the lab has no route": {routes(`100.64.8.5/24, 10.0.0.1/0, "fd7a:115c:a1e0:b1a:0:7:a14:5/120"`), []string{
			"route 100.64.8.0/24 is among", "route 0.0.0.0/0 makes it an exit node", "route fd7a:115c:a1e0:b1a:0:7:a14:0/120 is among Tailscale's 4via6"}},
		"a LAN there":                  {in("range: 100.64.8.0/24, router: office-router"), []string{"lan office: 100.64.8.0/24 is among the addresses Tailscale gives devices, and the lab's own devices have theirs there. The lab can't build a LAN there; leave it out of lab.yaml"}},
		"no range, router or address":  {in("hosts: { printer: {} }"), []string{"lan office: it has no range:", "lan office: it has no router:", "lan office: host printer has no ip:"}},
		"a router that isn't a device": {in("range: 10.20.0.0/24, router: office-gw"), []string{"lan office: router office-gw isn't a device; add it under devices:"}},
		"no route to a host": {in("range: 10.20.0.0/24, router: depot-router, hosts: { printer: { ip: 10.20.0.15 } }"), []string{
			"lan office: depot-router advertises no route to printer (10.20.0.15); add 10.20.0.0/24 to devices.depot-router.routes"}},
		"hosts outside, at its ends and twice": {in("range: 10.20.0.0/24, router: office-router, hosts: { a: { ip: 10.20.1.15 }, b: { ip: 10.20.0.0 }, c: { ip: 10.20.0.255 }, d: { ip: 10.20.0.9 }, e: { ip: 10.20.0.9 }, f: { ip: nine }, g: { ip: \"2001:db8::1\" } }"), []string{
			"lan office: host a has 10.20.1.15, which isn't in 10.20.0.0/24", "host b has 10.20.0.0, which is the network's own address", "host c has 10.20.0.255, which is the network's own address or its broadcast",
			"hosts d and e both have 10.20.0.9; give one another address", `host f: ip "nine"; want its address on the LAN`, "host g has 2001:db8::1, which isn't in 10.20.0.0/24"}},
		"no room":           {in("range: 10.20.0.0/30, router: office-router, hosts: { a: { ip: 10.20.0.1 } }"), []string{"lan office: 10.20.0.0/30 has room for 2 machines, and the lab needs one for each host and 2 for itself"}},
		"no room for any":   {in("range: 10.20.0.0/31, router: office-router"), []string{"lan office: 10.20.0.0/31 has room for 0 machines"}},
		"LANs that overlap": {in("range: 10.20.0.0/24, router: office-router") + "  depot: { range: 10.20.0.128/25, router: depot-router }\n", []string{"lans depot and office overlap (10.20.0.128/25, 10.20.0.0/24), and Docker can't hold both; keep one"}},
		"names used twice":  {in("range: 10.20.0.0/24, router: office-router, hosts: { office-router: { ip: 10.20.0.1 }, nas: { ip: 10.20.0.2 }, tailsuite-headscale: { ip: 10.20.0.3 }, Printer: { ip: 10.20.0.4 } }") + "  depot: { range: 10.30.0.0/24, router: depot-router, hosts: { nas: { ip: 10.30.0.2 } } }\n", []string{"office-router is both a device and a host on the LAN office; rename one", "nas is a host on both the LANs depot and office; rename one", "host tailsuite-headscale has the name of the lab's own control server; rename it", `host "Printer": a name is lower-case letters`}},
		"a LAN's name":      {strings.Replace(in("range: 10.20.0.0/24, router: office-router"), "office:", "The Office:", 1), []string{`lan "The Office": a name is lower-case letters, digits and hyphens`}},
		"listeners, as a device's": {in("range: 10.20.0.0/24, router: office-router, hosts: { printer: { ip: 10.20.0.15, listen: [{ https: 443 }, { icmp: 0 }, { tcp: 80 }, { http: 80 }, { tcp: 0 }] } }"), []string{
			"lan office: host printer: listen https isn't supported yet", "host printer: listen icmp: every device answers pings", "host printer: two listeners on port 80, both over TCP", "host printer: listen tcp port 0 out of range"}},
		"a router that's an SSH server": {"version: 1\ndevices:\n  office-router: { user: a@example.com, os: windows, ssh: true, listen: [{ tcp: 22 }], routes: [10.20.0.5/24] }\nlans:\n  office: { range: 10.20.0.0/24 }\n", []string{
			"device office-router: ssh: true, and Tailscale has no SSH server for windows", "device office-router: listen tcp on port 22, where its SSH server already listens",
			"device office-router: route 10.20.0.5/24 isn't the first address of its range", "lan office: it has no router:"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ReadLab(strings.NewReader(c.lab))
			if err == nil {
				t.Fatalf("no problem in:\n%s", c.lab)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("no %q in:\n%v", want, err)
				}
			}
			if got := strings.Count(err.Error(), "\n") + 1; got != len(c.want) {
				t.Errorf("%d problems, want %d:\n%v", got, len(c.want), err)
			}
		})
	}
	// An unknown key is a typo, here too.
	if _, err := ReadLab(strings.NewReader(in("range: 10.20.0.0/24, router: office-router, gateway: 10.20.0.1"))); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("a key lab.yaml doesn't have: %v", err)
	}
	// Nor can a machine be an SSH server: it runs no Tailscale.
	if _, err := ReadLab(strings.NewReader(in("range: 10.20.0.0/24, router: office-router, hosts: { printer: { ip: 10.20.0.15, ssh: true } }"))); err == nil || !strings.Contains(err.Error(), "ssh") {
		t.Errorf("a machine with an SSH server: %v", err)
	}
	// tofu/'s own problems come with the device's name.
	_, err := Load(project(t, map[string]string{TFVarsFile: `devices = {
  server = { tags = ["tag:prod"], routes = ["10.20.0.5/24", "10.30.0.0/16", "10.30.0.0/16", "all"] }
  db     = { tags = ["tag:db"] }
}
`}))
	for _, want := range []string{"tofu/tailnet.auto.tfvars: device server: route 10.20.0.5/24 isn't the first address of its range; write 10.20.0.0/24", "route 10.30.0.0/16 twice", `route "all" isn't written as a route is`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in: %v", want, err)
		}
	}
}

// Rewriting the values keeps the routes, and a device may have only those.
func TestSetDevicesKeepsRoutes(t *testing.T) {
	src := []byte(`devices = {
  office-router = { tags = ["tag:router"], routes = ["10.20.0.0/24", "0.0.0.0/0"] }
  relay         = { routes = ["2001:db8:20::/64"] }
  server        = { tags = ["tag:prod"] }
}
`)
	before, err := ReadTFVars(src, "tailnet.auto.tfvars")
	if err != nil {
		t.Fatal(err)
	}
	out, err := SetDevices(src, "tailnet.auto.tfvars", before.Devices)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ReadTFVars(out, "tailnet.auto.tfvars")
	if err != nil || fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("read back as %v, %v; want %v\n%s", after, err, before, out)
	}
	if n := strings.Count(string(out), "routes"); n != 2 {
		t.Errorf("%d devices have routes, want 2:\n%s", n, out)
	}
}

// Every kind of range, in each file, and then with the advice followed. What
// tofu/ has is production's, so no message says to take it out, and none sends
// anyone to lab.yaml with a range that doesn't load there.
func TestAdviceAboutRoutes(t *testing.T) {
	const lab = "version: 1\ndevices:\n  r: { user: a@example.com%s }\n"
	for _, c := range []struct{ route, says string }{
		{"10.20.0.0/24", "if r does advertise it, add it to devices.r.routes"},
		{"10.20.0.15/32", "if r does advertise it, add it to devices.r.routes"},
		{"203.0.113.0/24", "if r does advertise it, add it to devices.r.routes"},
		{"2001:db8:20::/64", "if r does advertise it, add it to devices.r.routes"},
		{"fd00:20::/64", "if r does advertise it, add it to devices.r.routes"},
		{"0.0.0.0/0", "if r does advertise it, write `exit_node: true` under devices.r"},
		{"::/0", "if r does advertise it, write `exit_node: true` under devices.r"},
		{"fd7a:115c:a1e0:b1a:0:7:a14:0/120", "nothing here tests it: fd7a:115c:a1e0:b1a:0:7:a14:0/120 is among Tailscale's 4via6 addresses"},
		{"fd7a:115c:a1e0::/48", "nothing here tests it: fd7a:115c:a1e0::/48 has fd7a:115c:a1e0:b1a::/64 in it"},
		{"0.0.0.0/1", "nothing here tests it: 0.0.0.0/1 has 100.64.0.0/10 in it"},
		{"128.0.0.0/1", "nothing here tests it"},
		{"100.80.0.0/16", "nothing here tests it: 100.80.0.0/16 is among the addresses Tailscale gives devices"},
		{"127.0.0.0/8", "nothing here tests it"},
		{"169.254.0.0/16", "nothing here tests it"},
		{"fe80::/10", "nothing here tests it"},
		{"224.0.0.0/4", "nothing here tests it"},
		{"192.0.2.0/24", "nothing here tests it: 192.0.2.0/24 has 192.0.2.77/32 in it"},
	} {
		load := func(routes string) (*Project, error) {
			return Load(project(t, map[string]string{LabFile: fmt.Sprintf(lab, routes), TFVarsFile: fmt.Sprintf("devices = { r = { routes = [%q] } }\n", c.route)}))
		}
		p, err := load("")
		if err != nil {
			t.Errorf("%s in tofu/ doesn't load: %v", c.route, err)
			continue
		}
		if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], c.says) || strings.Contains(p.Warnings[0], "out of tofu/") {
			t.Errorf("%s in tofu/ alone: %q, want %q", c.route, p.Warnings, c.says)
		}
		p, err = load(fmt.Sprintf(", routes: [%q]", c.route))
		if strings.Contains(c.says, "exit_node") {
			if err == nil || !strings.Contains(err.Error(), "write `exit_node: true` in its place") {
				t.Errorf("%s in lab.yaml: %v", c.route, err)
			}
			continue // TestExitNodes follows the advice
		}
		if strings.Contains(c.says, "add it to") {
			if err != nil || len(p.Warnings) != 0 {
				t.Errorf("%s, added to lab.yaml as it says: %v, %v", c.route, p, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "leave it out of lab.yaml") {
			t.Errorf("%s in lab.yaml: %v", c.route, err)
		}
	}
}

// lab.yaml says that a device is an exit node, and tofu/'s 0.0.0.0/0 turns it on.
// Neither range is ever among the routes that it advertises, so that nothing takes
// one for a route to a LAN.
func TestExitNodes(t *testing.T) {
	const tagged = "devices = {\n  exit-1 = { tags = [\"tag:exit\"]%s }\n}\n"
	lab := "version: 1\ndevices:\n  laptop: { user: a@example.com }\n  exit-1: { exit_node: %s, routes: [10.20.0.0/24] }\n"
	for _, c := range []struct {
		exit, routes string
		on           bool
		warns        []string
	}{
		{"true", `, routes = ["10.20.0.0/24", "0.0.0.0/0", "::/0"]`, true, nil},
		{"true", `, routes = ["0.0.0.0/0"]`, true, nil},
		{"true", `, routes = ["10.20.0.0/24"]`, false, nil},
		{"true", ``, false, nil},
		{"true", `, routes = ["::/0"]`, false, []string{"turns on ::/0 for exit-1 and not 0.0.0.0/0, so in the lab it isn't an exit node: list both"}},
		{"false", `, routes = ["0.0.0.0/0"]`, false, []string{"lab.yaml doesn't say that it is one"}},
	} {
		p, err := Load(project(t, map[string]string{LabFile: fmt.Sprintf(lab, c.exit), TFVarsFile: fmt.Sprintf(tagged, c.routes)}))
		if err != nil {
			t.Errorf("%+v: %v", c, err)
			continue
		}
		d, _ := p.Tailnet.Device("exit-1")
		if d.ExitNode != (c.exit == "true") || d.ExitNodeOn() != c.on || !slices.Equal(d.Routes.Advertised, prefixes("10.20.0.0/24")) || slices.Contains(d.Routes.On(), model.ExitRoute) {
			t.Errorf("%+v: %+v, on %v", c, d, d.ExitNodeOn())
		}
		if len(p.Warnings) != len(c.warns) || len(c.warns) > 0 && !strings.Contains(p.Warnings[0], c.warns[0]) {
			t.Errorf("%+v warns %q", c, p.Warnings)
		}
		// What an export writes loads as the same project.
		out, _, _, err := ExportTFVars(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Load(project(t, map[string]string{LabFile: fmt.Sprintf(lab, c.exit), TFVarsFile: string(out)}))
		if err != nil {
			t.Fatalf("%+v, exported: %v\n%s", c, err, out)
		}
		before, _ := p.Tailnet.MarshalJSON()
		after, _ := again.Tailnet.MarshalJSON()
		if string(before) != string(after) || strings.Contains(string(before), `"exitNode": true`) != d.ExitNode {
			t.Errorf("%+v: exported and read again:\n%s\nwas\n%s", c, after, before)
		}
	}
	// In a project with an exit node, nothing else can have the internet's name.
	const taken = "version: 1\ndevices:\n  r: { user: a@example.com, exit_node: %v, routes: [10.20.0.0/24] }\n"
	for rest, says := range map[string]string{
		"  internet: { user: a@example.com }\n":                                                          "internet is a device, and with the exit node r it's what a test calls the internet; rename it",
		"lans:\n  office: { range: 10.20.0.0/24, router: r, hosts: { internet: { ip: 10.20.0.15 } } }\n": "internet is a host on the LAN office, and with the exit node r",
	} {
		if _, err := ReadLab(strings.NewReader(fmt.Sprintf(taken, true) + rest)); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", rest, err, says)
		}
		if _, err := ReadLab(strings.NewReader(fmt.Sprintf(taken, false) + rest)); err != nil {
			t.Errorf("%s, with no exit node: %v", rest, err)
		}
	}
}
