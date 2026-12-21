//go:build integration

// Integration tests against a real Docker Engine:
//
//	go test -tags integration ./internal/sandbox/docker/
//
// They pull a pinned Tailscale image, start real tailscaled, and remove
// everything they create.
package docker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// tailscaleImage is the official client image, v1.102.5 (released
// 2026-09-29), pinned by its index digest.
const tailscaleImage = "tailscale/tailscale:v1.102.5@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065"

// tailscaled in kernel mode, with nothing to log in to and no logs sent
// anywhere. The lab network is internal, so it can't reach out anyway.
var tailscaled = []string{"tailscaled", "--tun=tailscale0", "--statedir=/tmp/tailscale", "--no-logs-no-support"}

func newSandbox(t *testing.T) *Sandbox {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sb, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := sb.Teardown(ctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
		assertGone(t, sb.cli, sb.RunID())
		_ = sb.Close()
	})
	return sb
}

// assertGone fails the test if anything labelled with the run remains.
func assertGone(t *testing.T, cli *client.Client, runID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runs, err := Runs(ctx, cli)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range runs {
		if id == runID {
			t.Errorf("run %s still has containers or networks", runID)
		}
	}
}

// waitFor polls check until it succeeds or the deadline passes. It's for
// tailscaled starting up, the one wait these tests need.
func waitFor(ctx context.Context, d time.Duration, check func() error) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		err := check()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("after %s: %w", d, err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func TestTailnetNodeRunsKernelTUN(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	node, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "laptop", Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: tailscaled})
	if err != nil {
		t.Fatal(err)
	}
	if !node.Addrs["lan"].IsValid() {
		t.Errorf("node has no address on lan: %v", node.Addrs)
	}
	if err := waitFor(ctx, 20*time.Second, func() error {
		return sandbox.CheckKernelTUN(ctx, sb, node, "tailscale0")
	}); err != nil {
		t.Fatal(err)
	}

	// The lab network is internal: no default route out of the lab.
	if got := defaultRoute(t, sb, node); got != "" {
		t.Errorf("an internal network has a default route: %q", got)
	}
}

// defaultRoute reads a node's default route. It only reads the routing
// table; nothing leaves the node.
func defaultRoute(t *testing.T, sb *Sandbox, node sandbox.Node) string {
	t.Helper()
	var routes bytes.Buffer
	if code, err := sb.Exec(context.Background(), node, sandbox.ExecSpec{Cmd: []string{"ip", "route", "show", "default"}, Stdout: &routes}); err != nil || code != 0 {
		t.Fatalf("ip route in %s: code %d, %v", node.Name, code, err)
	}
	return strings.TrimSpace(routes.String())
}

// The positive control for the route check: a network with Internet has a
// default route.
func TestInternetNetworkHasARoute(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	wan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "wan", Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	node, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "box", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{wan}, Entrypoint: []string{"sleep", "infinity"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := defaultRoute(t, sb, node); !strings.HasPrefix(got, "default via") {
		t.Errorf("a network with Internet has no default route: %q", got)
	}
}

// On an engine with Docker 28's isolated gateway mode, an internal lab
// network has no address on the host, so a node can't reach a host service
// through the network's gateway address, though the same listener answers
// the host. Older engines skip this test: the gap is stated where a lab
// starts and in 0019's "Given up" (0042).
func TestInternalNetworkIsolatedFromHostGateway(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	if !sb.HostGatewayIsolated() {
		t.Skipf("this engine doesn't support isolated gateway mode (Docker 28+ / API 1.48+): %s", sb.HostGatewayWarning())
	}
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	inspected, err := sb.cli.NetworkInspect(ctx, lan.ID, client.NetworkInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !inspected.Network.Internal {
		t.Error("lab network isn't internal")
	}
	if got := inspected.Network.Options[networkGatewayModeIPv4]; got != "isolated" {
		t.Errorf("network option %s = %q, want isolated", networkGatewayModeIPv4, got)
	}
	gateway, err := networkGatewayAddr(inspected.Network.Network)
	if err != nil {
		t.Fatal(err)
	}
	// A network with Internet keeps its gateway on Docker 28+. It gives
	// the node probe a positive control: the same node must reach the
	// same host listener through a gateway that has an address on the host.
	wan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "wan", Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	wanInspected, err := sb.cli.NetworkInspect(ctx, wan.ID, client.NetworkInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wanGateway, err := networkGatewayAddr(wanInspected.Network.Network)
	if err != nil {
		t.Fatal(err)
	}
	node, err := sb.StartNode(ctx, sandbox.NodeSpec{
		Name: "box", Role: sandbox.RoleService, Image: tailscaleImage,
		Networks: []sandbox.Network{lan, wan}, Entrypoint: []string{"sleep", "infinity"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Without a reserved gateway, an engine could give the first node that
	// address; the host listener isn't there, so pick the next one.
	if node.Addrs["lan"] == gateway {
		gateway = gateway.Next()
	}
	if node.Addrs["wan"] == wanGateway {
		wanGateway = wanGateway.Next()
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp4", "0.0.0.0:0") //nolint:gosec // G102: a lab node on the bridge must reach the host listener
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "host\n")
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	// Positive control: the same listener answers the host.
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("positive control: the host couldn't reach its listener on 127.0.0.1:%d: %v", port, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hostLine, err := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if err != nil || hostLine != "host\n" {
		t.Fatalf("positive control: listener answered %q, %v; want %q", hostLine, err, "host\n")
	}

	// A missing probe tool exits 127 (or 125/126 when timeout can't run
	// it); those must fail the test, not look like a deny. Check first.
	var tools bytes.Buffer
	code, err := sb.Exec(ctx, node, sandbox.ExecSpec{
		Cmd:    []string{"sh", "-c", "command -v nc >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1"},
		Stdout: &tools,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("the node lacks nc or timeout, so the probe can't run (exit %d)", code)
	}

	probe := func(target netip.Addr) (string, bool) {
		t.Helper()
		cmd := fmt.Sprintf("out=$(timeout 3 nc -w 2 %s %d </dev/null 2>/dev/null); code=$?; printf '%%d %%s' \"$code\" \"$out\"", target, port)
		var out bytes.Buffer
		code, err := sb.Exec(ctx, node, sandbox.ExecSpec{Cmd: []string{"sh", "-c", cmd}, Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("node probe exited %d: %s", code, out.String())
		}
		fields := strings.Fields(out.String())
		if len(fields) == 0 {
			t.Fatalf("node probe to %s:%d printed nothing", target, port)
		}
		switch fields[0] {
		case "125", "126", "127":
			t.Fatalf("node probe to %s:%d couldn't run the probe (status %s): %q", target, port, fields[0], out.String())
		}
		return out.String(), fields[0] == "0"
	}

	// Positive control: through a gateway with an address on the host,
	// the same node reaches the same listener.
	if out, reached := probe(wanGateway); !reached || !strings.Contains(out, "host") {
		t.Fatalf("positive control: node probe to non-isolated gateway %s:%d didn't reach the host listener: %q", wanGateway, port, out)
	}

	// From the node, try the gateway address Docker would give an internal
	// bridge: on an engine without isolated mode the bridge has it, so the
	// same wildcard listener answers there.
	if out, reached := probe(gateway); reached || strings.Contains(out, "host") {
		t.Errorf("a node reached the host listener through the isolated gateway %s:%d: %q", gateway, port, out)
	}
}

// networkGatewayAddr is the IPv4 gateway address Docker assigns an
// internal bridge, or would if the network had one. Isolated mode leaves
// the bridge without an address, so the IPAM config may not name one.
func networkGatewayAddr(n network.Network) (netip.Addr, error) {
	for _, cfg := range n.IPAM.Config {
		if !cfg.Subnet.IsValid() || !cfg.Subnet.Addr().Is4() {
			continue
		}
		if cfg.Gateway.IsValid() && !cfg.Gateway.IsUnspecified() {
			return cfg.Gateway.Unmap(), nil
		}
		return cfg.Subnet.Masked().Addr().Next(), nil
	}
	return netip.Addr{}, errors.New("network has no IPv4 subnet")
}

// The path the engines will use: the official image's own entrypoint
// (containerboot), which honours the TS_USERSPACE=false the sandbox sets.
// There's no auth key, and the network is internal, so it never logs in.
func TestOfficialEntrypointRunsKernelTUN(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	node, err := sb.StartNode(ctx, sandbox.NodeSpec{
		Name: "laptop", Image: tailscaleImage, Networks: []sandbox.Network{lan},
		Env: map[string]string{"TS_TAILSCALED_EXTRA_ARGS": "--no-logs-no-support"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := waitFor(ctx, 20*time.Second, func() error {
		return sandbox.CheckKernelTUN(ctx, sb, node, "tailscale0")
	}); err != nil {
		t.Fatal(err)
	}
}

// Exec runs commands only in this run's own nodes, even when another run
// has a node of the same name, as two runs of one plan do.
func TestExecRefusesOtherNodes(t *testing.T) {
	ctx := context.Background()
	a, b := newSandbox(t), newSandbox(t)
	db := func(sb *Sandbox) sandbox.Node {
		lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
		if err != nil {
			t.Fatal(err)
		}
		n, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "db", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: []string{"sleep", "infinity"}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	ours, theirs := db(a), db(b)
	if code, err := a.Exec(ctx, ours, sandbox.ExecSpec{Cmd: []string{"true"}}); err != nil || code != 0 {
		t.Fatalf("Exec in its own node: code %d, %v", code, err)
	}
	for _, n := range []sandbox.Node{theirs, {Name: "db", ID: "0123456789ab"}, {Name: "web", ID: ours.ID}} {
		if _, err := a.Exec(ctx, n, sandbox.ExecSpec{Cmd: []string{"true"}}); err == nil {
			t.Errorf("Exec ran in node %s (%s), which run %s didn't start", n.Name, n.ID, a.RunID())
		}
	}
}

// A command that never starts is an error, never an exit code: a caller
// could read a non-zero code as a deny.
func TestExecOfAMissingCommand(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	n, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "box", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: []string{"sleep", "infinity"}})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := sb.Exec(ctx, n, sandbox.ExecSpec{Cmd: []string{"/nonexistent/probe"}}); err == nil {
		t.Errorf("Exec of a missing command = %d, nil; want an error", code)
	}
}

// A node that runs tailscaled in userspace mode has no TUN interface, and
// CheckKernelTUN says so. Only a service can be made to run that way.
func TestCheckKernelTUNCatchesUserspace(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	userspace := []string{"tailscaled", "--tun=userspace-networking", "--statedir=/tmp/tailscale", "--no-logs-no-support"}
	if _, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "laptop", Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: userspace}); !errors.Is(err, sandbox.ErrUserspace) {
		t.Fatalf("a userspace tailnet node: err = %v, want ErrUserspace", err)
	}
	svc, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "svc", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: userspace})
	if err != nil {
		t.Fatal(err)
	}
	// Give tailscaled time to start, so the check isn't passing on an
	// empty node: wait for its socket.
	if err := waitFor(ctx, 20*time.Second, func() error {
		code, err := sb.Exec(ctx, svc, sandbox.ExecSpec{Cmd: []string{"tailscale", "status"}})
		if err != nil {
			return err
		}
		if code == 0 || code == 1 { // 1: logged out, which is fine
			return nil
		}
		return fmt.Errorf("tailscale status exited %d", code)
	}); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.CheckKernelTUN(ctx, sb, svc, "tailscale0"); !errors.Is(err, sandbox.ErrUserspace) {
		t.Fatalf("CheckKernelTUN on a userspace node = %v, want ErrUserspace", err)
	}
}

func TestExec(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	node, err := sb.StartNode(ctx, sandbox.NodeSpec{
		Name: "box", Role: sandbox.RoleService, Image: tailscaleImage,
		Networks:   []sandbox.Network{lan},
		Entrypoint: []string{"sleep", "infinity"},
		Files: []sandbox.File{
			{Path: "/opt/tailsuite/greet", Mode: 0o755, Content: []byte("#!/bin/sh\necho \"hello, $1\"\n")},
			{Path: "/tmp/lab.json", Mode: 0o644, Content: []byte("{}")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code, err := sb.Exec(ctx, node, sandbox.ExecSpec{
		Cmd:    []string{"sh", "-c", "cat; echo oops >&2; exit 3"},
		Stdin:  strings.NewReader("from stdin\n"),
		Stdout: &out, Stderr: &errOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || out.String() != "from stdin\n" || errOut.String() != "oops\n" {
		t.Errorf("code %d, stdout %q, stderr %q; want 3, %q, %q", code, out.String(), errOut.String(), "from stdin\n", "oops\n")
	}

	out.Reset()
	if code, err := sb.Exec(ctx, node, sandbox.ExecSpec{Cmd: []string{"/opt/tailsuite/greet", "lab"}, Stdout: &out}); err != nil || code != 0 {
		t.Fatalf("the copied file: code %d, %v", code, err)
	}
	if out.String() != "hello, lab\n" {
		t.Errorf("the copied file said %q", out.String())
	}

	// Copying a file into an existing directory leaves the directory alone.
	out.Reset()
	if code, err := sb.Exec(ctx, node, sandbox.ExecSpec{Cmd: []string{"stat", "-c", "%a %U", "/tmp"}, Stdout: &out}); err != nil || code != 0 {
		t.Fatalf("stat /tmp: code %d, %v", code, err)
	}
	if got := strings.TrimSpace(out.String()); got != "1777 root" {
		t.Errorf("/tmp after a copy = %q, want 1777 root", got)
	}

	// A cancelled context stops the wait.
	cctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := sb.Exec(cctx, node, sandbox.ExecSpec{Cmd: []string{"sleep", "30"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Exec after the deadline = %v, want DeadlineExceeded", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("Exec took %s to notice its deadline", time.Since(start))
	}
}

func TestNamesLabelsAndDuplicates(t *testing.T) {
	ctx := context.Background()
	sb := newSandbox(t)
	lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"}); err == nil {
		t.Error("a second network named lan was created")
	}
	spec := sandbox.NodeSpec{Name: "db", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: []string{"sleep", "infinity"}}
	node, err := sb.StartNode(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sb.StartNode(ctx, spec); err == nil {
		t.Error("a second node named db was started")
	}
	other := spec
	other.Name = "web"
	other.Networks = []sandbox.Network{{Name: "lan", ID: "not-this-runs"}}
	if _, err := sb.StartNode(ctx, other); err == nil {
		t.Error("a node joined a network from outside the run")
	}

	got, err := sb.cli.ContainerInspect(ctx, node.ID, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "/" + sandbox.ResourceName(sb.RunID(), "db"); got.Container.Name != want {
		t.Errorf("container name = %q, want %q", got.Container.Name, want)
	}
	if l := got.Container.Config.Labels; l[sandbox.LabelRun] != sb.RunID() || l[sandbox.LabelName] != "db" || l[sandbox.LabelRole] != "service" {
		t.Errorf("labels = %v", l)
	}
}

// Two runs side by side: tearing one down leaves the other alone.
func TestRunsAreIsolated(t *testing.T) {
	ctx := context.Background()
	a, b := newSandbox(t), newSandbox(t)
	for _, sb := range []*Sandbox{a, b} {
		lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "db", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: []string{"sleep", "infinity"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.Teardown(ctx); err != nil {
		t.Fatalf("a second teardown: %v", err)
	}
	runs, err := Runs(ctx, a.cli)
	if err != nil {
		t.Fatal(err)
	}
	var aLeft, bLeft bool
	for _, id := range runs {
		aLeft = aLeft || id == a.RunID()
		bLeft = bLeft || id == b.RunID()
	}
	if aLeft || !bLeft {
		t.Errorf("after tearing down %s: runs = %v", a.RunID(), runs)
	}
}

// An interrupt tears the lab down. The test runs itself as a child, which
// starts a node and waits; the parent sends it SIGINT and checks that the
// run is gone.
func TestInterruptTearsDown(t *testing.T) {
	if os.Getenv("TAILSUITE_SANDBOX_CHILD") == "1" {
		runChild()
		return
	}
	ctx := context.Background()
	cli, err := Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, os.Args[0], "-test.run=^TestInterruptTearsDown$", "-test.v") //nolint:gosec // G204: it runs this test binary itself
	cmd.Env = append(os.Environ(), "TAILSUITE_SANDBOX_CHILD=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	// The child prints "RUN <id>" once its node is up. Read all of its
	// output, as Wait requires.
	runID := make(chan string, 1)
	drained := make(chan []string, 1)
	go func() {
		var lines []string
		sent := false
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines = append(lines, sc.Text())
			if id, ok := strings.CutPrefix(sc.Text(), "RUN "); ok && !sent {
				runID <- id
				sent = true
			}
		}
		if !sent {
			runID <- ""
		}
		drained <- lines
	}()
	var id string
	select {
	case id = <-runID:
	case <-time.After(2 * time.Minute):
	}
	if id == "" {
		_ = cmd.Process.Kill()
		t.Fatalf("the child never reported a run; stdout:\n%s\nstderr:\n%s", strings.Join(<-drained, "\n"), stderr.String())
	}
	t.Cleanup(func() { _ = TeardownRun(context.Background(), cli, id) })

	runs, err := Runs(ctx, cli)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range runs {
		found = found || r == id
	}
	if !found {
		t.Fatalf("run %s isn't up before the interrupt", id)
	}

	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	// Its output ends when it exits; Wait comes after the last read.
	var lines []string
	select {
	case lines = <-drained:
	case <-time.After(sandbox.TeardownTimeout + 30*time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the child didn't exit after SIGINT")
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the child: %v; stdout:\n%s\nstderr:\n%s", err, strings.Join(lines, "\n"), stderr.String())
	}
	assertGone(t, cli, id)
}

func runChild() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sb, err := New(ctx)
	if err != nil {
		fmt.Println("ERROR", err)
		os.Exit(1)
	}
	defer func() { _ = sb.Close() }()
	err = sandbox.Run(ctx, sb, func(ctx context.Context) error {
		lan, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: "lan"})
		if err != nil {
			return err
		}
		if _, err := sb.StartNode(ctx, sandbox.NodeSpec{Name: "db", Role: sandbox.RoleService, Image: tailscaleImage, Networks: []sandbox.Network{lan}, Entrypoint: []string{"sleep", "infinity"}}); err != nil {
			return err
		}
		fmt.Println("RUN " + sb.RunID())
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Println("ERROR", err)
		os.Exit(1)
	}
}
