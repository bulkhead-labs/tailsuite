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
