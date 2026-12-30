package docker

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// startAnswers are an engine's, to a run that starts nodes.
var startAnswers = map[string]string{
	"/networks/create":   `{"Id": "net-made"}`,
	"/containers/create": `{"Id": "made"}`,
	"/connect":           ``,
	"/start":             ``,
	"/made/json":         `{"Id": "made"}`,
	image[strings.LastIndex(image, ":")+1:] + "/json": `{"Id": "image"}`,
}

// startLab starts a node of each kind in s, on the networks of a lab.
func startLab(t *testing.T, s *Sandbox) {
	t.Helper()
	ctx := context.Background()
	inside, err := s.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "tailnet"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "wan", Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []sandbox.NodeSpec{
		{Name: "control", Role: sandbox.RoleService, Image: image, Networks: []sandbox.Network{inside}, Memory: 256 << 20},
		{Name: "laptop", Image: image, Networks: []sandbox.Network{inside, out}, Env: map[string]string{"A": "b"}, Cmd: []string{"tailscaled"}},
	} {
		if _, err := s.StartNode(ctx, spec); err != nil {
			t.Fatal(err)
		}
	}
}

// A run without a LAN asks Docker for exactly what it asked before there were
// any, on every engine. The file is what the code before #237 sent. A new
// version of Docker's client may word it differently: compare the two then.
func TestARunWithoutALANIsAsBefore(t *testing.T) {
	want, err := os.ReadFile("testdata/run-without-a-lan.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, endpointSysctls := range []bool{false, true} {
		cli, asked := engineRecords(t, startAnswers)
		s := &Sandbox{cli: cli, runID: "0a1b2c3d", isolatedGateway: true, endpointSysctls: endpointSysctls, networks: map[string]sandbox.Network{}, nodes: map[string]sandbox.Node{}}
		startLab(t, s)
		if got := asked(); got != string(want) {
			t.Errorf("endpointSysctls %v: it asks for\n%s\nand before for\n%s", endpointSysctls, got, want)
		}
	}
}

// A later command knows by its networks' driver that a run has a LAN. What it
// adds is then as the first one would have made it: the host isn't on a network,
// and no node answers for another's address.
func TestAttachToARunWithALAN(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, driver    string
		endpointSysctls bool
		network, arp    string // in what's asked for
	}{
		{"no LAN", "bridge", true, `"Driver":"bridge"`, ""},
		{"a LAN, before Docker 27", "macvlan", false, `"Driver":"macvlan"`, `"net.ipv4.conf.eth1.proxy_arp":"0"`},
		{"a LAN", "macvlan", true, `"Driver":"macvlan"`, `"DriverOpts":{"com.docker.network.endpoint.sysctls":"net.ipv4.conf.IFNAME.proxy_arp=0"}`},
	} {
		answers := map[string]string{
			"/networks":        `[{"Id": "net-first", "Driver": "` + tc.driver + `", "Labels": {"` + sandbox.LabelName + `": "first"}}]`,
			"/containers/json": `[{"Id": "old", "State": "running", "Labels": {"` + sandbox.LabelName + `": "printer", "` + sandbox.LabelRole + `": "machine"}}]`,
			"/old/json":        `{"Id": "old"}`,
		}
		for path, body := range startAnswers {
			answers[path] = body
		}
		cli, asked := engineRecords(t, answers)
		s := &Sandbox{cli: cli, runID: "0a1b2c3d", endpointSysctls: tc.endpointSysctls, networks: map[string]sandbox.Network{}, nodes: map[string]sandbox.Node{}}
		if err := s.attach(ctx); err != nil {
			t.Fatal(err)
		}
		added, err := s.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "added"})
		if err != nil {
			t.Fatal(err)
		}
		if got := asked(); !strings.Contains(got, tc.network) {
			t.Errorf("%s: a network added later: %s", tc.name, got)
		}
		if _, err := s.StartNode(ctx, sandbox.NodeSpec{Name: "later", Image: image, Networks: []sandbox.Network{s.networks["first"], added}}); err != nil {
			t.Fatal(err)
		}
		got := asked()
		if tc.arp == "" && strings.Contains(got, "proxy_arp") || !strings.Contains(got, tc.arp) {
			t.Errorf("%s: a node added later: %s; want %s", tc.name, got, tc.arp)
		}
		// Each of its interfaces: the first comes with the container, the next after.
		if n := strings.Count(got, "IFNAME"); tc.arp != "" && tc.endpointSysctls && n != 2 {
			t.Errorf("%s: %d of its 2 endpoints: %s", tc.name, n, got)
		}
	}
}
