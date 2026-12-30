//go:build integration

package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func shell(t *testing.T, sb *Sandbox, n sandbox.Node, script string) string {
	t.Helper()
	var out bytes.Buffer
	code, err := sb.Exec(context.Background(), n, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil || code != 0 {
		t.Fatalf("%s: %q exited %d, %v: %s", n.Name, script, code, err, out.String())
	}
	return strings.TrimSpace(out.String())
}

func inspect(t *testing.T, sb *Sandbox, n sandbox.Node) *container.HostConfig {
	t.Helper()
	got, err := sb.cli.ContainerInspect(context.Background(), n.ID, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return got.Container.HostConfig
}

// proxyARPs are a node's settings for answering in another's place, one for each
// interface, and those for all of them and for new ones.
const proxyARPs = "cd /proc/sys/net/ipv4/conf && grep . */proxy_arp"

// allProxyARPs is what proxyARPs gives where each has this value, on a node
// with this many networks.
func allProxyARPs(value string, networks int) string {
	want := []string{"all/proxy_arp:" + value, "default/proxy_arp:" + value}
	for i := range networks {
		want = append(want, "eth"+strconv.Itoa(i)+"/proxy_arp:"+value)
	}
	return strings.Join(want, "\n")
}

// hostAddrs are this computer's IPv4 addresses.
func hostAddrs(t *testing.T) []netip.Addr {
	t.Helper()
	list, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			out = append(out, p.Addr())
		}
	}
	return out
}

// hostRoutes are the ranges in this computer's main routing table.
func hostRoutes(t *testing.T) []netip.Prefix {
	t.Helper()
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		f := strings.Fields(line)
		addr, err1 := hex.DecodeString(f[1])
		mask, err2 := hex.DecodeString(f[7])
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		slices.Reverse(addr)
		bits := 0
		for m := binary.LittleEndian.Uint32(mask); m&(1<<31) != 0; m <<= 1 {
			bits++
		}
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte(addr)), bits))
	}
	return out
}

// A LAN has its real range, and the host is no part of it. The machine has its
// own address, also when it's the first, and nothing else. The router is on
// the LAN and on another network, whose way out stays the only one.
func TestALANOfItsOwn(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	v, err := sb.cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Docker %s, API %s", v.Version, v.APIVersion)

	r := netip.MustParsePrefix("10.22.0.0/24")
	first, routerIP := netip.MustParseAddr("10.22.0.1"), netip.MustParseAddr("10.22.0.254")
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan-office", Range: r, Spare: netip.MustParseAddr("10.22.0.253")})
	if err != nil {
		t.Fatal(err)
	}
	// "a…" and "z…", since Docker may choose by a network's name which one gives
	// a node its default route.
	var out [2]sandbox.Network
	for i, name := range []string{"a-tailnet", "z-tailnet"} {
		if out[i], err = sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: name, Internet: true}); err != nil {
			t.Fatal(err)
		}
	}
	idle := []string{"sleep", "infinity"}
	at := func(a netip.Addr) map[string]netip.Addr { return map[string]netip.Addr{"lan-office": a} }
	machine, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "printer", Role: sandbox.RoleMachine, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Addrs: at(first), Entrypoint: idle})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("the host", func(t *testing.T) {
		// The control: a network with a way out gives the host both. Where it
		// didn't, Docker's computer isn't this one.
		wan, err := sb.cli.NetworkInspect(ctx, out[0].ID, client.NetworkInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		theirs := wan.Network.IPAM.Config[0].Subnet
		own, routes := hostAddrs(t), hostRoutes(t)
		if !slices.ContainsFunc(own, theirs.Contains) {
			t.Skip("this test can't read the addresses and routes of Docker's computer: it's another one")
		}
		if !slices.Contains(routes, theirs) {
			t.Fatalf("the host has no route to %s, so its absence elsewhere shows nothing", theirs)
		}
		if slices.ContainsFunc(own, r.Contains) {
			t.Errorf("the host has an address in %s", r)
		}
		if slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Bits() > 0 && p.Overlaps(r) }) {
			t.Errorf("the host has a route in %s", r)
		}
	})

	t.Run("the machine", func(t *testing.T) {
		if machine.Addrs["lan-office"] != first {
			t.Errorf("addresses: %v", machine.Addrs)
		}
		if got := shell(t, sb, machine, "ip -4 route"); strings.Contains(got, "\n") || !strings.HasPrefix(got, "10.22.0.0/24 dev ") {
			t.Errorf("its routes: %q; want the one to its LAN", got)
		}
		// So the host doesn't hear what it sends.
		if got := shell(t, sb, machine, "ip -d link show eth0"); !strings.Contains(got, "macvlan mode bridge") {
			t.Errorf("its interface: %q; want a macvlan one", got)
		}
		if got := shell(t, sb, machine, "grep -E 'Cap(Prm|Eff|Bnd)' /proc/1/status | grep -vc 0000000000000000 || true"); got != "0" {
			t.Errorf("it has capabilities: %s", shell(t, sb, machine, "grep Cap /proc/1/status"))
		}
		if h := inspect(t, sb, machine); len(h.Devices) != 0 || h.Privileged || len(h.CapAdd) != 0 {
			t.Errorf("its container: devices %v, privileged %v, added %v", h.Devices, h.Privileged, h.CapAdd)
		}
		// Without any, it still listens on a port below 1024.
		if got := shell(t, sb, machine, "(sleep 1 | nc -l -p 22 >/dev/null) & sleep 0.3; netstat -ltn | grep -c :22"); got != "1" {
			t.Errorf("listening on port 22: %q", got)
		}
	})

	t.Run("a later command", func(t *testing.T) {
		again, err := Attach(ctx, sb.RunID())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = again.Close() }()
		if got := again.Nodes(); len(got) != 1 || got[0].Name != "printer" || got[0].Role != sandbox.RoleMachine || got[0].Addrs["lan-office"] != first {
			t.Errorf("it finds %+v", got)
		}
	})

	for i, name := range []string{"a-router", "z-router"} {
		t.Run(name, func(t *testing.T) {
			routerIP := routerIP
			if i == 1 {
				routerIP = netip.MustParseAddr("10.22.0.252")
			}
			router, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: name, Image: tailscaleImage, Networks: []sandbox.Network{out[i], lan}, Addrs: at(routerIP), Forward: true, Entrypoint: idle})
			if err != nil {
				t.Fatal(err)
			}
			plain, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: name + "-plain", Image: tailscaleImage, Networks: []sandbox.Network{out[i]}, Entrypoint: idle})
			if err != nil {
				t.Fatal(err)
			}
			got, want := inspect(t, sb, router), inspect(t, sb, plain)
			if !slices.Equal(got.CapAdd, want.CapAdd) || !slices.Equal(got.CapDrop, want.CapDrop) || got.Privileged || len(got.Devices) != len(want.Devices) || !slices.Equal(got.SecurityOpt, want.SecurityOpt) {
				t.Errorf("a router's container gets more than another device's: %+v, %+v", got, want)
			}
			if got := shell(t, sb, router, "cat /proc/sys/net/ipv4/ip_forward"); got != "1" {
				t.Errorf("ip_forward = %s", got)
			}
			via := strings.Fields(defaultRoute(t, sb, router))
			dev := strings.Fields(shell(t, sb, router, "ip -o -4 addr show to "+router.Addrs[out[i].Name].String()))
			if len(via) < 5 || len(dev) < 2 || via[4] != dev[1] {
				t.Errorf("its default route is %q, and the network with a way out is on %q", via, dev)
			}
			// It's on the LAN, and finds the machine there.
			shell(t, sb, router, "ping -c 1 -W 2 "+first.String())
			// Neither answers in another's place, on any of its interfaces.
			for n, networks := range map[*sandbox.Node]int{&router: 2, &plain: 1, &machine: 1} {
				if got := withoutLo(shell(t, sb, *n, proxyARPs)); got != allProxyARPs("0", networks) {
					t.Errorf("%s: %s", n.Name, got)
				}
			}
		})
	}

	// They're 0 on most computers anyway. So the control is a node whose every
	// such option says 1: they reach each of its interfaces, on this Docker.
	t.Run("proxy ARP is set on each interface", func(t *testing.T) {
		arp := proxyARPOffByName
		if sb.endpointSysctls {
			arp = proxyARPOffByEndpoint
		}
		spec := sandbox.NodeSpec{Name: "control", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{out[0], lan}, Addrs: at(netip.MustParseAddr("10.22.0.20")), Entrypoint: idle}
		opts := createOptions(sb.runID, spec, arp)
		for k := range opts.HostConfig.Sysctls {
			opts.HostConfig.Sysctls[k] = "1"
		}
		second := endpoint(spec, lan, arp)
		for _, ep := range []*network.EndpointSettings{opts.NetworkingConfig.EndpointsConfig[out[0].ID], second} {
			for k, v := range ep.DriverOpts {
				ep.DriverOpts[k] = strings.Replace(v, "=0", "=1", 1)
			}
		}
		made, err := sb.cli.ContainerCreate(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sb.cli.NetworkConnect(ctx, lan.ID, client.NetworkConnectOptions{Container: made.ID, EndpointConfig: second}); err != nil {
			t.Fatal(err)
		}
		if _, err := sb.cli.ContainerStart(ctx, made.ID, client.ContainerStartOptions{}); err != nil {
			t.Fatal(err)
		}
		control := sandbox.Node{Name: "control", ID: made.ID}
		sb.nodes["control"] = control
		if got := withoutLo(shell(t, sb, control, proxyARPs)); got != allProxyARPs("1", 2) {
			t.Errorf("set to 1, they are %s", got)
		}
	})
}

// withoutLo takes the loopback's own line out: nobody else is there.
func withoutLo(settings string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(settings, "\n"), func(l string) bool { return strings.HasPrefix(l, "lo/") }), "\n")
}

// This computer is on the LAN's range, and has a machine's very own address. The
// machine still answers for it, over ping too, which carries no name. Once a node
// is gone, nobody answers in its place: for a machine, for a router, on the lab's
// own network, and for an address that nobody ever had. No message here gives an
// address, since they're this computer's: not one of a command that failed, nor a
// MAC address, which Docker can make from the IP address.
func TestALANWithThisComputersAddress(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	networks, err := sb.cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var its netip.Addr
	var r netip.Prefix
	for _, a := range hostAddrs(t) {
		r = netip.PrefixFrom(a, 24).Masked()
		if last := a.As4()[3]; a.IsPrivate() && last != 0 && last != 255 && len(Clashes(networks.Items, []model.LAN{{Range: r}})) == 0 {
			its = a
			break
		}
	}
	if !its.IsValid() {
		t.Skip("this computer has no private address outside Docker's networks")
	}
	next := r.Addr()
	other := func() netip.Addr {
		if next = next.Next(); next == its {
			next = next.Next()
		}
		return next
	}
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan-office", Range: r, Spare: other()})
	if err != nil {
		t.Fatal("creating the LAN failed")
	}
	tailnet, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "tailnet"})
	if err != nil {
		t.Fatal("creating the lab's own network failed")
	}
	start := func(name string, role sandbox.Role, at netip.Addr, networks ...sandbox.Network) sandbox.Node {
		spec := sandbox.NodeSpec{Name: name, Role: role, Image: tailscaleImage, Networks: networks, Forward: role == "", Entrypoint: []string{"sleep", "infinity"}}
		if at.IsValid() {
			spec.Addrs = map[string]netip.Addr{"lan-office": at}
		}
		n, err := sb.StartNode(ctx, spec)
		if err != nil {
			t.Fatalf("starting %s failed", name)
		}
		return n
	}
	var printerMAC string
	routerIP, nobody := other(), other()
	printer := start("printer", sandbox.RoleMachine, its, lan)
	camera := start("camera", sandbox.RoleMachine, other(), lan)
	router := start("office-router", "", routerIP, tailnet, lan)
	laptop := start("laptop", "", netip.Addr{}, tailnet)
	run := func(what string, n sandbox.Node, script string) string {
		t.Helper()
		var out bytes.Buffer
		if code, err := sb.Exec(ctx, n, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out}); err != nil || code != 0 {
			t.Fatalf("%s: %s failed (exit %d)", n.Name, what, code)
		}
		return strings.TrimSpace(out.String())
	}
	mac := func(n sandbox.Node) string {
		return run("reading its MAC address", n, "cat /sys/class/net/eth0/address")
	}
	// asks pings an address, and gives how many answers came, and whether it's
	// printer who said to have it.
	asks := func(from sandbox.Node, to netip.Addr) string {
		out := run("a ping", from, "ping -c 2 -W 1 "+to.String()+" | sed -n 's/.*transmitted, \\([0-9]*\\) .*received.*/\\1/p'; ip neigh show "+to.String()+" | sed -n 's/.*lladdr \\([^ ]*\\).*/\\1/p'")
		answers, who, known := strings.Cut(out, "\n")
		switch _, err := strconv.Atoi(answers); {
		case err != nil:
			return "nobody knows how many"
		case !known:
			return answers
		case who == printerMAC:
			return answers + ", from printer"
		default:
			return answers + ", from another node"
		}
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: answers: %s; want %s", what, got, want)
		}
	}
	stop := func(n sandbox.Node) {
		now := 0
		if _, err := sb.cli.ContainerStop(ctx, n.ID, client.ContainerStopOptions{Timeout: &now}); err != nil {
			t.Fatalf("stopping %s failed", n.Name)
		}
	}

	printerMAC = mac(printer)
	want("office-router asks printer", asks(router, its), "2, from printer")
	want("office-router asks an address nobody has", asks(router, nobody), "0")
	want("camera asks an address nobody has", asks(camera, nobody), "0")

	stop(printer)
	// It still has the stopped one's entry, so what it sends goes to nobody.
	want("office-router asks printer, just stopped", asks(router, its), "0, from printer")
	run("forgetting who has which address", router, "ip neigh flush all")
	want("office-router asks printer, stopped", asks(router, its), "0")
	want("camera asks printer, stopped", asks(camera, its), "0")
	if _, err := sb.cli.ContainerStart(ctx, printer.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal("starting printer again failed")
	}
	printerMAC = mac(printer) // another one, on some versions
	want("office-router asks printer, started again", asks(router, its), "2, from printer")
	want("camera asks printer, started again", asks(camera, its), "2, from printer")

	stop(router)
	want("camera asks office-router, stopped", asks(camera, routerIP), "0")
	want("laptop asks office-router on the lab's own network, stopped", asks(laptop, router.Addrs["tailnet"]), "0")
}

// Whatever has a LAN's range, the same words say so, before anything is made
// and when it's found out only then.
func TestALANsRangeInUse(t *testing.T) {
	ctx := context.Background()
	sb, other := newSandbox(t), newSandbox(t)
	r := netip.MustParsePrefix("10.23.0.0/24")
	spec := sandbox.NetworkSpec{Name: "lan-office", Range: r, Spare: netip.MustParseAddr("10.23.0.253")}
	lans := []model.LAN{{Name: "office", Range: r, Router: "office-router"}}
	if err := CheckRanges(ctx, sb.cli, lans); err != nil {
		t.Fatalf("before anything has it: %v", err)
	}
	inUse := func(what, want string) {
		t.Helper()
		var clash *RangeError
		if err := CheckRanges(ctx, sb.cli, lans); !errors.As(err, &clash) || err.Error() != "lan office: "+want+" Nothing was created." {
			t.Errorf("%s, before: %v\nwant: %s", what, err, want)
		}
		if _, err := sb.CreateNetwork(ctx, spec); !errors.As(err, &clash) || err.Error() != want {
			t.Errorf("%s, refused by Docker: %v\nwant: %s", what, err, want)
		}
	}

	if _, err := other.CreateNetwork(ctx, spec); err != nil {
		t.Fatal(err)
	}
	inUse("another lab", "another tailsuite lab (run "+other.RunID()+") has 10.23.0.0/24. Take it down first, with tailsuite down --run "+other.RunID()+", and run this again.")
	if err := other.Teardown(ctx); err != nil {
		t.Fatal(err)
	}

	// Not a lab's, so nothing but this test removes it.
	name := sandbox.ResourceName(sb.RunID(), "not-a-lab")
	for _, subnet := range []string{"10.23.0.0/24", "10.23.0.0/16", "10.23.0.64/26"} {
		made, err := sb.cli.NetworkCreate(ctx, name, client.NetworkCreateOptions{Driver: "bridge", Internal: true, IPAM: &network.IPAM{Config: []network.IPAMConfig{{Subnet: netip.MustParsePrefix(subnet)}}}})
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if _, err := sb.cli.NetworkRemove(ctx, made.ID, client.NetworkRemoveOptions{}); err != nil {
					t.Error(err)
				}
			}()
			inUse("a network with "+subnet, `Docker's network "`+name+`" already has `+subnet+", and Docker can't hold 10.23.0.0/24 beside it. Remove that network, or give it another range, and run this again.")
		}()
	}
	// Once it's free, the LAN can have it.
	if err := CheckRanges(ctx, sb.cli, lans); err != nil {
		t.Error(err)
	}
	if _, err := sb.CreateNetwork(ctx, spec); err != nil {
		t.Error(err)
	}
}
