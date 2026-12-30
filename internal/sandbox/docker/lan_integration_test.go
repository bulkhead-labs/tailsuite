//go:build integration

package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"slices"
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
		own, err := HostAddrs(ctx, sb.cli)
		if err != nil {
			t.Fatal(err)
		}
		if !own.Known {
			t.Skip("this test can't read the addresses and routes of Docker's computer: " + own.Why)
		}
		// The control: a network with a way out gives the host both.
		wan, err := sb.cli.NetworkInspect(ctx, out[0].ID, client.NetworkInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		theirs := wan.Network.IPAM.Config[0].Subnet
		routes := hostRoutes(t)
		if !slices.ContainsFunc(own.Addrs, theirs.Contains) || !slices.Contains(routes, theirs) {
			t.Fatalf("the host has no address or no route in %s, so its absence elsewhere shows nothing", theirs)
		}
		if slices.ContainsFunc(own.Addrs, r.Contains) {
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
		})
	}
}

// Whatever has a LAN's range, the same words say so, before anything is made
// and when it's found out only then.
func TestALANsRangeInUse(t *testing.T) {
	ctx := context.Background()
	sb, other := newSandbox(t), newSandbox(t)
	r := netip.MustParsePrefix("10.23.0.0/24")
	spec := sandbox.NetworkSpec{Name: "lan-office", Range: r, Spare: netip.MustParseAddr("10.23.0.253")}
	lans := []model.LAN{{Name: "office", Range: r, Router: "office-router"}}
	if _, err := CheckRanges(ctx, sb.cli, lans); err != nil {
		t.Fatalf("before anything has it: %v", err)
	}
	inUse := func(what, want string) {
		t.Helper()
		var clash *RangeError
		if _, err := CheckRanges(ctx, sb.cli, lans); !errors.As(err, &clash) || err.Error() != "lan office: "+want+" Nothing was created." {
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
	if _, err := CheckRanges(ctx, sb.cli, lans); err != nil {
		t.Error(err)
	}
	if _, err := sb.CreateNetwork(ctx, spec); err != nil {
		t.Error(err)
	}
}
