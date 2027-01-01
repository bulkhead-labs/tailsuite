package docker

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

const image = "tailscale/tailscale:v1.102.5@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065"

func TestCreateOptionsTailnetNode(t *testing.T) {
	spec := sandbox.NodeSpec{
		Name:     "laptop",
		Role:     sandbox.RoleTailnetNode,
		Image:    image,
		Networks: []sandbox.Network{{Name: "lan", ID: "net-lan"}, {Name: "wan", ID: "net-wan"}},
		Env:      map[string]string{"TS_STATE_DIR": "/var/lib/tailscale"},
		Cmd:      []string{"tailscaled"},
	}
	opts := createOptions("0a1b2c3d", spec, proxyARPAsItIs)

	if opts.Name != "tailsuite-0a1b2c3d-laptop" {
		t.Errorf("Name = %q", opts.Name)
	}
	if opts.Config.Hostname != "laptop" || opts.Config.Image != image {
		t.Errorf("Hostname, Image = %q, %q", opts.Config.Hostname, opts.Config.Image)
	}
	wantEnv := []string{"TS_STATE_DIR=/var/lib/tailscale", "TS_USERSPACE=false"}
	if !slices.Equal(opts.Config.Env, wantEnv) {
		t.Errorf("Env = %q, want %q", opts.Config.Env, wantEnv)
	}
	if spec.Env["TS_USERSPACE"] != "" {
		t.Error("createOptions changed the caller's Env map")
	}
	wantLabels := map[string]string{
		sandbox.LabelRun:  "0a1b2c3d",
		sandbox.LabelName: "laptop",
		sandbox.LabelRole: "tailnet-node",
	}
	for k, v := range wantLabels {
		if opts.Config.Labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, opts.Config.Labels[k], v)
		}
	}
	host := opts.HostConfig
	if !slices.Equal(host.CapAdd, []string{"NET_ADMIN"}) {
		t.Errorf("CapAdd = %q, want NET_ADMIN only", host.CapAdd)
	}
	if host.Privileged {
		t.Error("a node must not be privileged")
	}
	if host.Init == nil || !*host.Init {
		t.Error("a node has no init process to reap orphans")
	}
	if host.DNS != nil {
		t.Errorf("DNS = %v, want the computer's own", host.DNS)
	}
	spec.Resolver = netip.MustParseAddr("172.18.0.2")
	if got := createOptions("0a1b2c3d", spec, proxyARPAsItIs).HostConfig; !slices.Equal(got.DNS, []netip.Addr{spec.Resolver}) || !slices.Equal(got.CapAdd, host.CapAdd) {
		t.Errorf("with a resolver: DNS = %v, CapAdd = %q", got.DNS, got.CapAdd)
	}
	if len(host.Devices) != 1 || host.Devices[0].PathOnHost != "/dev/net/tun" || host.Devices[0].PathInContainer != "/dev/net/tun" {
		t.Errorf("Devices = %+v, want /dev/net/tun", host.Devices)
	}
	if host.Memory != sandbox.DefaultNodeMemory || host.MemorySwap != host.Memory {
		t.Errorf("Memory, MemorySwap = %d, %d, want %d with no swap", host.Memory, host.MemorySwap, sandbox.DefaultNodeMemory)
	}
	eps := opts.NetworkingConfig.EndpointsConfig
	if len(eps) != 1 || eps["net-lan"] == nil || !slices.Equal(eps["net-lan"].Aliases, []string{"laptop"}) {
		t.Errorf("EndpointsConfig = %+v, want only the first network, aliased laptop", eps)
	}
}

func TestCreateOptionsService(t *testing.T) {
	opts := createOptions("0a1b2c3d", sandbox.NodeSpec{
		Name:     "control",
		Role:     sandbox.RoleService,
		Image:    image,
		Networks: []sandbox.Network{{Name: "lan", ID: "net-lan"}},
		Memory:   256 << 20,
	}, proxyARPAsItIs)
	if len(opts.HostConfig.CapAdd) != 0 || len(opts.HostConfig.Devices) != 0 {
		t.Errorf("a service got %q and %+v", opts.HostConfig.CapAdd, opts.HostConfig.Devices)
	}
	if slices.Contains(opts.Config.Env, "TS_USERSPACE=false") {
		t.Error("a service got TS_USERSPACE")
	}
	if opts.HostConfig.Memory != 256<<20 {
		t.Errorf("Memory = %d", opts.HostConfig.Memory)
	}
}

// A router gets one setting of its own network namespace, and otherwise what
// every tailnet node gets.
func TestRouterOptions(t *testing.T) {
	office, tailnet := sandbox.Network{Name: "lan-office", ID: "net-office"}, sandbox.Network{Name: "tailnet", ID: "net-tailnet"}
	at := netip.MustParseAddr("10.20.0.254")
	device := sandbox.NodeSpec{Name: "office-router", Role: sandbox.RoleTailnetNode, Image: image, Networks: []sandbox.Network{tailnet}}
	router := device
	router.Forward = true
	router.Networks = []sandbox.Network{office, tailnet}
	router.Addrs = map[string]netip.Addr{"lan-office": at}
	plain, opts := createOptions("0a1b2c3d", device, proxyARPAsItIs), createOptions("0a1b2c3d", router, proxyARPAsItIs)

	if !maps.Equal(opts.HostConfig.Sysctls, map[string]string{"net.ipv4.ip_forward": "1"}) || plain.HostConfig.Sysctls != nil {
		t.Errorf("Sysctls = %v, and %v for a device that isn't a router", opts.HostConfig.Sysctls, plain.HostConfig.Sysctls)
	}
	opts.HostConfig.Sysctls = nil
	if !reflect.DeepEqual(opts.HostConfig, plain.HostConfig) {
		t.Errorf("a router's container is\n%+v\nand another device's\n%+v", opts.HostConfig, plain.HostConfig)
	}
	if ep := opts.NetworkingConfig.EndpointsConfig["net-office"]; ep == nil || ep.IPAMConfig == nil || ep.IPAMConfig.IPv4Address != at {
		t.Errorf("the router's address on the LAN: %+v", ep)
	}
	if ep := endpoint(router, tailnet, proxyARPAsItIs); ep.IPAMConfig != nil {
		t.Errorf("an address nobody asked for on the tailnet network: %+v", ep.IPAMConfig)
	}
}

// A machine on a LAN gets less than any other node: no device, and none of
// Docker's own capabilities.
func TestMachineOptions(t *testing.T) {
	office := sandbox.Network{Name: "lan-office", ID: "net-office"}
	at := netip.MustParseAddr("10.20.0.15")
	opts := createOptions("0a1b2c3d", sandbox.NodeSpec{
		Name: "printer", Role: sandbox.RoleMachine, Image: image, Networks: []sandbox.Network{office}, Addrs: map[string]netip.Addr{"lan-office": at},
	}, proxyARPAsItIs)
	h := opts.HostConfig
	if len(h.CapAdd) != 0 || !slices.Equal(h.CapDrop, []string{"ALL"}) || len(h.Devices) != 0 || h.Privileged || len(h.Sysctls) != 0 {
		t.Errorf("CapAdd %q, CapDrop %q, devices %+v, privileged %v, sysctls %v", h.CapAdd, h.CapDrop, h.Devices, h.Privileged, h.Sysctls)
	}
	if ep := opts.NetworkingConfig.EndpointsConfig["net-office"]; ep == nil || ep.IPAMConfig == nil || ep.IPAMConfig.IPv4Address != at {
		t.Errorf("the machine's address: %+v", ep)
	}
	if opts.Config.Labels[sandbox.LabelRole] != "machine" {
		t.Errorf("labels = %v", opts.Config.Labels)
	}
}

// In a run with a LAN, no node answers for another's address, whatever the host's
// settings are, on each of its interfaces. How that's said depends on the engine.
func TestProxyARPIsOff(t *testing.T) {
	const all, byDefault = "net.ipv4.conf.all.proxy_arp", "net.ipv4.conf.default.proxy_arp"
	office, tailnet := sandbox.Network{Name: "lan-office", ID: "net-office"}, sandbox.Network{Name: "tailnet", ID: "net-tailnet"}
	for _, role := range []sandbox.Role{sandbox.RoleTailnetNode, sandbox.RoleService, sandbox.RoleMachine} {
		spec := sandbox.NodeSpec{Name: "node", Role: role, Image: image, Networks: []sandbox.Network{tailnet, office}, Forward: role == sandbox.RoleTailnetNode}
		for arp, tc := range map[proxyARP]struct {
			sysctls map[string]string
			driver  map[string]string
		}{
			proxyARPAsItIs:        {map[string]string{}, nil},
			proxyARPOffByName:     {map[string]string{all: "0", byDefault: "0", "net.ipv4.conf.eth0.proxy_arp": "0", "net.ipv4.conf.eth1.proxy_arp": "0"}, nil},
			proxyARPOffByEndpoint: {map[string]string{all: "0", byDefault: "0"}, map[string]string{"com.docker.network.endpoint.sysctls": "net.ipv4.conf.IFNAME.proxy_arp=0"}},
		} {
			if spec.Forward {
				tc.sysctls["net.ipv4.ip_forward"] = "1"
			}
			opts := createOptions("0a1b2c3d", spec, arp)
			if got := opts.HostConfig.Sysctls; !maps.Equal(got, tc.sysctls) {
				t.Errorf("%s, %d: sysctls %v, want %v", role, arp, got, tc.sysctls)
			}
			for _, ep := range []*network.EndpointSettings{opts.NetworkingConfig.EndpointsConfig["net-tailnet"], endpoint(spec, office, arp)} {
				if !reflect.DeepEqual(ep, &network.EndpointSettings{Aliases: []string{"node"}, DriverOpts: tc.driver}) {
					t.Errorf("%s, %d: endpoint %+v", role, arp, ep)
				}
			}
		}
	}
}

func TestSupportsEndpointSysctls(t *testing.T) {
	// Docker 23.0, 26.1, 27.0, 28.0, and one that doesn't say.
	for api, want := range map[string]bool{"1.42": false, "1.45": false, "1.46": true, "1.48": true, "2.0": true, "": false} {
		if got := supportsEndpointSysctls(client.ServerVersionResult{APIVersion: api}); got != want {
			t.Errorf("API %q: %v", api, got)
		}
	}
}

func TestTarFiles(t *testing.T) {
	r, err := tarFiles([]sandbox.File{
		{Path: "/opt/tailsuite/bin/agent", Mode: 0o755, Content: []byte("binary")},
		{Path: "/opt/tailsuite/agent.json", Mode: 0o644, Content: []byte("{}")},
		{Path: "/etc/motd", Mode: 0o644, Content: nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		name string
		dir  bool
		mode int64
		body string
	}
	var got []entry
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, entry{hdr.Name, hdr.Typeflag == tar.TypeDir, hdr.Mode, string(body)})
	}
	// No directory entries: Docker would apply their mode and owner to
	// directories that already exist.
	want := []entry{
		{"opt/tailsuite/bin/agent", false, 0o755, "binary"},
		{"opt/tailsuite/agent.json", false, 0o644, "{}"},
		{"etc/motd", false, 0o644, ""},
	}
	if !slices.Equal(got, want) {
		t.Errorf("archive:\n got %+v\nwant %+v", got, want)
	}
}

func TestEnvListIsSorted(t *testing.T) {
	got := envList(map[string]string{"B": "2", "A": "1", "C": "x=y"})
	if !slices.Equal(got, []string{"A=1", "B=2", "C=x=y"}) {
		t.Errorf("envList = %q", got)
	}
}

func TestCheckEngineVersion(t *testing.T) {
	for _, v := range []string{"26.0.0", "26.1.5+dfsg1", "26.0.1-rc1", "27.3.1", "29.0.0", "25.0.5", "25.0.14", "23.0.11", "23.0.17"} {
		if err := checkEngineVersion(v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"26.0.0-rc1", "26.0.0-rc3", "25.0.4", "25.0.0", "24.0.9", "24.0.0", "23.0.10", "20.10.24+dfsg1", "19.03.15", "", "dev", "26.1", "26.x.0"} {
		if err := checkEngineVersion(v); err == nil {
			t.Errorf("%s: accepted", v)
		}
	}
}

func TestCheckEngineSkipsPodman(t *testing.T) {
	podman := client.ServerVersionResult{Version: "5.2.0", Components: []system.ComponentVersion{{Name: "Podman Engine", Version: "5.2.0"}}}
	if err := checkEngine(podman); err != nil {
		t.Errorf("podman: %v", err)
	}
	old := client.ServerVersionResult{Version: "24.0.7", Components: []system.ComponentVersion{{Name: "Engine", Version: "24.0.7"}}}
	if err := checkEngine(old); err == nil {
		t.Error("Docker 24.0.7 was accepted")
	}
}

func TestProjectLabel(t *testing.T) {
	s := &Sandbox{runID: "0a1b2c3d", project: "0123456789abcdef"}
	if l := s.withProject(labels(s.runID, "db", sandbox.RoleTailnetNode)); l[sandbox.LabelProject] != "0123456789abcdef" || l[sandbox.LabelRun] != "0a1b2c3d" {
		t.Errorf("labels = %v", l)
	}
	if l := (&Sandbox{runID: "0a1b2c3d"}).withProject(labels("0a1b2c3d", "db", "")); len(l) != 2 {
		t.Errorf("a sandbox with no project labelled one: %v", l)
	}
}

func TestSupportsIsolatedGateway(t *testing.T) {
	for _, tc := range []struct {
		name string
		v    client.ServerVersionResult
		want bool
	}{
		{"Docker 28.0.0, API 1.48", client.ServerVersionResult{Version: "28.0.0", APIVersion: "1.48"}, true},
		{"Docker 29, API 1.49", client.ServerVersionResult{Version: "29.0.0", APIVersion: "1.49"}, true},
		{"Docker 28.0.0-rc1 reports API 1.48", client.ServerVersionResult{Version: "28.0.0-rc1", APIVersion: "1.48"}, true},
		{"API 1.48.0", client.ServerVersionResult{Version: "28.0.0", APIVersion: "1.48.0"}, true},
		{"API 1.100", client.ServerVersionResult{Version: "28.0.0", APIVersion: "1.100"}, true},
		{"API 2.0", client.ServerVersionResult{Version: "28.0.0", APIVersion: "2.0"}, true},
		{"API 1.47", client.ServerVersionResult{Version: "27.3.1", APIVersion: "1.47"}, false},
		{"API 1.45", client.ServerVersionResult{Version: "26.1.5+dfsg1", APIVersion: "1.45"}, false},
		{"API version wins over a newer version", client.ServerVersionResult{Version: "28.0.0", APIVersion: "1.47"}, false},
		{"API version wins over an older version", client.ServerVersionResult{Version: "27.3.1", APIVersion: "1.48"}, true},
		{"version fallback 28.0.0", client.ServerVersionResult{Version: "28.0.0"}, true},
		{"version fallback 28.0.1-rc1", client.ServerVersionResult{Version: "28.0.1-rc1"}, true},
		{"version fallback 27.3.1", client.ServerVersionResult{Version: "27.3.1"}, false},
		{"version fallback 26.1.5", client.ServerVersionResult{Version: "26.1.5+dfsg1"}, false},
		{"version fallback prerelease 28.0.0-rc1 is before 28.0.0", client.ServerVersionResult{Version: "28.0.0-rc1"}, false},
		{"bad API version falls back to version", client.ServerVersionResult{Version: "28.0.0", APIVersion: "dev"}, true},
		{"unknown both", client.ServerVersionResult{Version: "dev", APIVersion: "dev"}, false},
		{"Podman 5.2.0 with API 1.48", client.ServerVersionResult{
			Version: "5.2.0", APIVersion: "1.48",
			Components: []system.ComponentVersion{{Name: "Podman Engine", Version: "5.2.0"}},
		}, false},
		{"Podman 6 with API 1.56", client.ServerVersionResult{
			Version: "6.0.0", APIVersion: "1.56",
			Components: []system.ComponentVersion{{Name: "Podman Engine", Version: "6.0.0"}},
		}, false},
	} {
		if got := supportsIsolatedGateway(tc.v); got != tc.want {
			t.Errorf("%s: supportsIsolatedGateway = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHostGatewayWarning(t *testing.T) {
	ok := client.ServerVersionResult{Version: "28.0.0", APIVersion: "1.48"}
	if isolated, gap := hostGatewayIsolation(ok); !isolated || gap != "" {
		t.Errorf("Docker 28: isolated %v, warning %q; want true and no warning", isolated, gap)
	}
	s := &Sandbox{}
	if s.HostGatewayIsolated() || s.HostGatewayWarning() != "" {
		t.Errorf("zero Sandbox: isolated %v, warning %q", s.HostGatewayIsolated(), s.HostGatewayWarning())
	}
	s = &Sandbox{isolatedGateway: true}
	if !s.HostGatewayIsolated() || s.HostGatewayWarning() != "" {
		t.Errorf("isolated Sandbox: isolated %v, warning %q", s.HostGatewayIsolated(), s.HostGatewayWarning())
	}

	old := client.ServerVersionResult{Version: "26.1.5+dfsg1", APIVersion: "1.45"}
	isolated, gap := hostGatewayIsolation(old)
	if isolated {
		t.Error("Docker 26 is marked isolated")
	}
	for _, want := range []string{"Docker <28", "host services", "bridge gateway", "Docker 28+", "API 1.48+", "26.1.5+dfsg1"} {
		if !strings.Contains(gap, want) {
			t.Errorf("Docker 26 warning %q lacks %q", gap, want)
		}
	}

	podman := client.ServerVersionResult{Version: "5.2.0", APIVersion: "1.48", Components: []system.ComponentVersion{{Name: "Podman Engine", Version: "5.2.0"}}}
	isolated, gap = hostGatewayIsolation(podman)
	if isolated {
		t.Error("Podman is marked isolated")
	}
	for _, want := range []string{"Podman", "host services", "bridge gateway", "isolated gateway option"} {
		if !strings.Contains(gap, want) {
			t.Errorf("Podman warning %q lacks %q", gap, want)
		}
	}
}

func TestNetworkCreateOptions(t *testing.T) {
	labLabels := labels("0a1b2c3d", "lan", "")
	internal := networkCreateOptions(sandbox.NetworkSpec{Name: "lan"}, labLabels, true, false)
	if !internal.Internal || internal.Driver != "bridge" {
		t.Errorf("internal network options = %+v, want bridge and internal", internal)
	}
	if got := internal.Options[networkGatewayModeIPv4]; got != "isolated" {
		t.Errorf("%s = %q, want isolated", networkGatewayModeIPv4, got)
	}
	if internal.Labels[sandbox.LabelRun] != "0a1b2c3d" {
		t.Errorf("labels = %v", internal.Labels)
	}

	wan := networkCreateOptions(sandbox.NetworkSpec{Name: "wan", Internet: true}, labels("0a1b2c3d", "wan", ""), true, false)
	if wan.Internal || len(wan.Options) != 0 {
		t.Errorf("Internet network options = %+v, want no isolated gateway", wan)
	}

	old := networkCreateOptions(sandbox.NetworkSpec{Name: "lan"}, labLabels, false, false)
	if !old.Internal || len(old.Options) != 0 {
		t.Errorf("older engine network options = %+v, want internal with no unsupported option", old)
	}
}

// A LAN's network is the same on every Docker version, and the host isn't on it,
// nor on another internal network of the same run.
func TestLANNetworkOptions(t *testing.T) {
	r, spare := netip.MustParsePrefix("10.20.0.0/24"), netip.MustParseAddr("10.20.0.253")
	lan, tailnet := sandbox.NetworkSpec{Name: "lan-office", Range: r, Spare: spare}, sandbox.NetworkSpec{Name: "tailnet"}
	// Said, so that no default of Docker's own settings puts it on a real card.
	apart := map[string]string{"parent": "", "macvlan_mode": "bridge"}
	for _, isolated := range []bool{false, true} {
		o := networkCreateOptions(lan, labels("0a1b2c3d", "lan-office", ""), isolated, true)
		if !o.Internal || o.Driver != "macvlan" || !maps.Equal(o.Options, apart) {
			t.Errorf("isolated %v: %+v", isolated, o)
		}
		if o.IPAM == nil || len(o.IPAM.Config) != 1 || o.IPAM.Config[0].Subnet != r || o.IPAM.Config[0].Gateway != spare {
			t.Errorf("isolated %v: addresses %+v", isolated, o.IPAM)
		}
		if o := networkCreateOptions(tailnet, nil, isolated, true); !o.Internal || o.Driver != "macvlan" || !maps.Equal(o.Options, apart) || o.IPAM != nil {
			t.Errorf("isolated %v: the lab's own network beside a LAN: %+v", isolated, o)
		}
	}
	// A way out goes through the host.
	if o := networkCreateOptions(sandbox.NetworkSpec{Name: "tailnet", Internet: true}, nil, true, true); o.Internal || o.Driver != "bridge" || len(o.Options) != 0 {
		t.Errorf("a network with a way out, beside a LAN: %+v", o)
	}
	// Podman would put a LAN on a real card, so it gets none.
	s := &Sandbox{podman: true}
	if _, err := s.CreateNetwork(context.Background(), lan); !errors.Is(err, errPodmanLAN) {
		t.Errorf("a LAN on Podman: %v", err)
	}
}

// Once a run has a LAN, its other networks follow, so the LANs come first. And
// a Docker that can't make such a network says what it takes.
func TestLANsComeFirst(t *testing.T) {
	ctx := context.Background()
	lan := sandbox.NetworkSpec{Name: "lan-office", Range: netip.MustParsePrefix("10.20.0.0/24"), Spare: netip.MustParseAddr("10.20.0.253")}
	run := func(answers map[string]string) *Sandbox {
		return &Sandbox{cli: engineAnswers(t, answers), runID: "0a1b2c3d", networks: map[string]sandbox.Network{}}
	}
	made := map[string]string{"/networks/create": `{"Id": "made"}`}
	s := run(made)
	if _, err := s.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "tailnet"}); err != nil || s.lans {
		t.Errorf("a run without a LAN: %v, lans %v", err, s.lans)
	}
	if _, err := s.CreateNetwork(ctx, lan); err == nil || !strings.Contains(err.Error(), "LANs have to come before") {
		t.Errorf("a LAN after the lab's own network: %v", err)
	}
	s = run(made)
	second := lan
	second.Name = "lan-workshop"
	for _, spec := range []sandbox.NetworkSpec{lan, second, {Name: "tailnet"}} {
		if _, err := s.CreateNetwork(ctx, spec); err != nil || !s.lans {
			t.Errorf("%s: %v, lans %v", spec.Name, err, s.lans)
		}
	}
	s = run(nil)
	if _, err := s.CreateNetwork(ctx, lan); err == nil || !strings.Contains(err.Error(), "its macvlan driver") || !strings.Contains(err.Error(), "the engine is unwell") || s.lans {
		t.Errorf("a Docker without macvlan: %v, lans %v", err, s.lans)
	}
	s.lans = true
	if _, err := s.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "tailnet"}); err == nil || !strings.Contains(err.Error(), "its macvlan driver") {
		t.Errorf("the lab's own network beside a LAN isn't asked for as macvlan: %v", err)
	}
}
