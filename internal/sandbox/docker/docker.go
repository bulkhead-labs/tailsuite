// Package docker is the Docker sandbox (decision 0003). It speaks the
// Docker Engine API through the official client, so Podman's compatible
// API serves too.
package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// Sandbox is a sandbox.Sandbox on a Docker Engine.
type Sandbox struct {
	cli     *client.Client
	runID   string
	arch    string
	project string // the LabelProject value, or ""
	podman  bool   // Podman's API, which can't hold a LAN (0068)

	// isolatedGateway is whether internal lab networks are created with
	// Docker 28's isolated gateway mode. gatewayGap says why they aren't
	// when it's false, for a warning where a lab starts (#54, 0042).
	isolatedGateway bool
	gatewayGap      string

	// endpointSysctls is whether the engine takes a setting for one interface
	// with the endpoint, not with the container (supportsEndpointSysctls).
	endpointSysctls bool

	mu       sync.Mutex
	lans     bool // the run has a LAN
	networks map[string]sandbox.Network
	nodes    map[string]sandbox.Node
}

var _ sandbox.Sandbox = (*Sandbox)(nil)

// New connects to the Docker Engine chosen the way the docker CLI does
// (DOCKER_HOST, DOCKER_CONTEXT, the current context in the Docker config, or
// the default socket) and returns a sandbox for a new run.
func New(ctx context.Context) (*Sandbox, error) { return NewFor(ctx, "") }

// NewFor is New for a project: everything the run creates also carries
// the project's label, so RunsOf finds it.
func NewFor(ctx context.Context, project string) (*Sandbox, error) {
	runID, err := sandbox.NewRunID()
	if err != nil {
		return nil, err
	}
	cli, v, err := connect(ctx)
	if err != nil {
		return nil, err
	}
	// Lab nodes are Linux, and so is the node agent they run.
	if v.Os != "linux" {
		_ = cli.Close()
		return nil, fmt.Errorf("docker: the Docker Engine runs %s containers; tailsuite's lab nodes are Linux", v.Os)
	}
	isolated, gap := hostGatewayIsolation(v)
	return &Sandbox{
		cli:             cli,
		runID:           runID,
		arch:            v.Arch,
		project:         project,
		podman:          isPodmanEngine(v),
		isolatedGateway: isolated,
		gatewayGap:      gap,
		endpointSysctls: supportsEndpointSysctls(v),
		networks:        map[string]sandbox.Network{},
		nodes:           map[string]sandbox.Node{},
	}, nil
}

// Attach returns a sandbox for a run that's already up, such as the lab
// `tailsuite up` holds, with its nodes and networks as the Docker
// Engine reports them. Every node must be running. Teardown tears that run
// down.
func Attach(ctx context.Context, runID string) (*Sandbox, error) {
	if err := sandbox.CheckRunID(runID); err != nil {
		return nil, err
	}
	cli, v, err := connect(ctx)
	if err != nil {
		return nil, err
	}
	isolated, gap := hostGatewayIsolation(v)
	s := &Sandbox{cli: cli, runID: runID, arch: v.Arch, podman: isPodmanEngine(v), isolatedGateway: isolated, gatewayGap: gap, endpointSysctls: supportsEndpointSysctls(v), networks: map[string]sandbox.Network{}, nodes: map[string]sandbox.Node{}}
	if err := s.attach(ctx); err != nil {
		_ = cli.Close()
		return nil, err
	}
	return s, nil
}

func (s *Sandbox) attach(ctx context.Context) error {
	filter := client.Filters{}.Add("label", sandbox.LabelRun+"="+s.runID)
	networks, err := s.cli.NetworkList(ctx, client.NetworkListOptions{Filters: filter})
	if err != nil {
		return fmt.Errorf("docker: listing run %s's networks: %w", s.runID, err)
	}
	for _, n := range networks.Items {
		name := n.Labels[sandbox.LabelName]
		s.networks[name] = sandbox.Network{Name: name, ID: n.ID}
		// Only a run with a LAN has such a network (networkCreateOptions).
		if n.Driver == lanDriver {
			s.lans = true
		}
	}
	containers, err := s.cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filter})
	if err != nil {
		return fmt.Errorf("docker: listing run %s's nodes: %w", s.runID, err)
	}
	if len(containers.Items) == 0 {
		return fmt.Errorf("docker: run %s has no nodes", s.runID)
	}
	for _, c := range containers.Items {
		name := c.Labels[sandbox.LabelName]
		if c.State != container.StateRunning {
			return fmt.Errorf("docker: run %s's node %s is %s, not running", s.runID, name, c.State)
		}
		inspect, err := s.cli.ContainerInspect(ctx, c.ID, client.ContainerInspectOptions{})
		if err != nil {
			return fmt.Errorf("docker: inspecting node %s: %w", name, err)
		}
		node := sandbox.Node{Name: name, ID: c.ID, Role: sandbox.Role(c.Labels[sandbox.LabelRole]), Addrs: map[string]netip.Addr{}}
		if settings := inspect.Container.NetworkSettings; settings != nil {
			for nname := range s.networks {
				if ep := settings.Networks[sandbox.ResourceName(s.runID, nname)]; ep != nil {
					node.Addrs[nname] = ep.IPAddress
				}
			}
		}
		s.nodes[name] = node
	}
	return nil
}

// Nodes lists the run's nodes this sandbox knows, by name.
func (s *Sandbox) Nodes() []sandbox.Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]sandbox.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b sandbox.Node) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Connect returns a client for the Docker Engine chosen the way the docker
// CLI does (see New), after checking that it answers, and that its internal
// networks keep DNS inside the lab.
func Connect(ctx context.Context) (*client.Client, error) {
	cli, _, err := connect(ctx)
	return cli, err
}

func connect(ctx context.Context) (*client.Client, client.ServerVersionResult, error) {
	ep, err := resolveEndpoint()
	if err != nil {
		return nil, client.ServerVersionResult{}, err
	}
	var opts []client.Opt
	if ep.context != defaultDockerContext {
		// A named context supplies its own host; ignore DOCKER_TLS_* env.
		opts = []client.Opt{client.WithHost(ep.host), client.WithAPIVersionFromEnv()}
	} else {
		// The default context keeps the docker client's env handling for
		// DOCKER_HOST TLS and API version.
		opts = []client.Opt{client.WithTLSClientConfigFromEnv(), client.WithHost(ep.host), client.WithAPIVersionFromEnv()}
	}
	// New negotiates the API version by default.
	cli, err := client.New(opts...)
	if err != nil {
		return nil, client.ServerVersionResult{}, fmt.Errorf("docker: connecting to the Docker Engine at %s (context %q): %w", ep.host, ep.context, err)
	}
	if _, err := cli.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		_ = cli.Close()
		return nil, client.ServerVersionResult{}, unreachableError(cli.DaemonHost(), ep.context, err)
	}
	v, err := cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err == nil {
		err = checkEngine(v)
	}
	if err != nil {
		_ = cli.Close()
		return nil, client.ServerVersionResult{}, fmt.Errorf("docker: %w", err)
	}
	return cli, v, nil
}

func isPodmanEngine(v client.ServerVersionResult) bool {
	for _, c := range v.Components {
		if c.Name == "Podman Engine" {
			return true
		}
	}
	return false
}

// checkEngine refuses a Docker Engine whose internal networks forward DNS
// queries out of the lab, through the host's resolver (CVE-2024-29018).
// Podman's networking is its own, and isn't checked (decision 0019).
func checkEngine(v client.ServerVersionResult) error {
	if isPodmanEngine(v) {
		return nil
	}
	return checkEngineVersion(v.Version)
}

// parseEngineVersion splits a Docker Engine version (name only, no build
// metadata) into major, minor, patch and a prerelease suffix, as in
// 26.1.5+dfsg1 or 28.0.0-rc1.
func parseEngineVersion(version string) (major, minor, patch int, pre string, ok bool) {
	core, pre, _ := strings.Cut(strings.SplitN(version, "+", 2)[0], "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return 0, 0, 0, "", false
	}
	nums := make([]int, 3)
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return 0, 0, 0, "", false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], pre, true
}

// checkEngineVersion accepts the Docker Engine versions with the fix for
// CVE-2024-29018: 26.0.0 and later, 25.0.5 and later in 25.x, and 23.0.11
// and later in 23.x. 24.x never got it.
func checkEngineVersion(version string) error {
	major, minor, patch, pre, ok := parseEngineVersion(version)
	if !ok {
		return fmt.Errorf("engine version %q: can't tell whether it has the fix for CVE-2024-29018, so the lab couldn't be kept inside its networks", version)
	}
	safe := major > 26 ||
		(major == 26 && (minor > 0 || patch > 0 || pre == "")) ||
		(major == 25 && (minor > 0 || patch >= 5)) ||
		(major == 23 && (minor > 0 || patch >= 11))
	if !safe {
		return fmt.Errorf("this Docker Engine (%s) can send DNS queries from the lab's internal networks out through the host (CVE-2024-29018); tailsuite needs 26.0.0 or later, 25.0.5+ or 23.0.11+", version)
	}
	return nil
}

// hostGatewayIsolation reports whether the engine supports the isolated
// gateway mode for internal bridge networks (#54), and when it doesn't, a
// warning for where a lab starts. Older engines still run: tailsuite warns
// instead of refusing them (0042).
func hostGatewayIsolation(v client.ServerVersionResult) (bool, string) {
	if isPodmanEngine(v) {
		return false, "internal lab networks on Podman still let nodes reach host services through the bridge gateway; Podman doesn't support Docker 28's isolated gateway option"
	}
	if supportsIsolatedGateway(v) {
		return true, ""
	}
	version := v.Version
	if version == "" {
		version = "unknown version"
	}
	return false, fmt.Sprintf("internal lab networks on Docker <28 still let nodes reach host services through the bridge gateway; Docker 28+ (API 1.48+) isolates it (this engine is %s)", version)
}

// supportsIsolatedGateway reports whether the Docker Engine accepts
// com.docker.network.bridge.gateway_mode_ipv4=isolated. Docker 28.0 added
// it, at API 1.48. Podman's compatible API doesn't implement it.
func supportsIsolatedGateway(v client.ServerVersionResult) bool {
	if isPodmanEngine(v) {
		return false
	}
	if major, minor, ok := parseAPIVersion(v.APIVersion); ok {
		return major > 1 || (major == 1 && minor >= 48)
	}
	// Version fallback when the API version isn't usable. A 28.0.0
	// prerelease isn't counted as 28.0.0, like checkEngineVersion's
	// prerelease rule.
	major, minor, patch, pre, ok := parseEngineVersion(v.Version)
	if !ok {
		return false
	}
	return major > 28 || (major == 28 && (minor > 0 || patch > 0 || pre == ""))
}

// supportsEndpointSysctls reports whether the Docker Engine takes a setting for
// one interface as an option of the endpoint. Docker 27.0 added it, at API 1.46,
// and API 1.48 refuses one that names the interface with the container.
func supportsEndpointSysctls(v client.ServerVersionResult) bool {
	major, minor, ok := parseAPIVersion(v.APIVersion)
	return ok && (major > 1 || (major == 1 && minor >= 46))
}

// parseAPIVersion parses a Docker API version such as "1.48" or "1.48.0"
// into major and minor.
func parseAPIVersion(version string) (major, minor int, ok bool) {
	parts := strings.Split(version, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, false
	}
	nums := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], true
}

// Close closes the connection to the Docker Engine. It doesn't tear down.
func (s *Sandbox) Close() error { return s.cli.Close() }

// Arch is the Docker host's architecture, as Go names it (amd64, arm64):
// the one its Linux nodes run, so the node agent must be built for it.
func (s *Sandbox) Arch() string { return s.arch }

// HostGatewayIsolated reports whether internal lab networks are created
// without an address on the host, using Docker 28's isolated gateway mode
// (#54). False on older Docker Engines and Podman.
func (s *Sandbox) HostGatewayIsolated() bool { return s.isolatedGateway }

// HostGatewayWarning says why internal lab networks can still reach host
// services through the bridge gateway, or is empty when they can't. `up`
// and a `test` starting its own lab show it on stderr where the lab starts.
func (s *Sandbox) HostGatewayWarning() string { return s.gatewayGap }

// RunID implements sandbox.Sandbox.
func (s *Sandbox) RunID() string { return s.runID }

// networkGatewayModeIPv4 is Docker's bridge option for the IPv4 gateway
// mode. "isolated" leaves an internal bridge without an address on the
// host (Docker 28+, API 1.48+). Lab networks are IPv4-only today, so there
// is no gateway_mode_ipv6 to set; if they get IPv6, it gets isolated too.
const networkGatewayModeIPv4 = "com.docker.network.bridge.gateway_mode_ipv4"

// lanDriver is the driver of every internal network in a run with a LAN, and of
// no other network of a run.
const lanDriver = "macvlan"

// networkCreateOptions is the network a spec asks for. lans says that the run
// has a LAN, which spec may be.
func networkCreateOptions(spec sandbox.NetworkSpec, labels map[string]string, isolatedGateway, lans bool) client.NetworkCreateOptions {
	opts := client.NetworkCreateOptions{
		Driver:   "bridge",
		Internal: !spec.Internet,
		Labels:   labels,
	}
	if spec.Range.IsValid() {
		opts.IPAM = &network.IPAM{Config: []network.IPAMConfig{{Subnet: spec.Range, Gateway: spec.Spare}}}
	}
	// The host hears everything on a bridge, with an address there or without.
	// Asked who has the address of a node that's gone, it can answer, and pass
	// what it then gets on to a real network (0068). It isn't on a macvlan
	// network: that one hangs on a device that drops whatever no node takes.
	// Docker makes one where the parent is empty. Both options are said,
	// since Docker's settings can have a default for them, and a parent
	// would be a real network card.
	if lans && !spec.Internet {
		opts.Driver = lanDriver
		opts.Options = map[string]string{"parent": "", "macvlan_mode": "bridge"}
		return opts
	}
	// Only internal networks get isolated mode; a WAN network needs its
	// gateway. On older engines the option isn't sent: Docker 27 rejects
	// it, and 26 ignores it (0042).
	if !spec.Internet && isolatedGateway {
		opts.Options = map[string]string{networkGatewayModeIPv4: "isolated"}
	}
	return opts
}

// CreateNetwork implements sandbox.Sandbox. A network without Internet is
// internal: Docker gives it no route out of the host, and on Docker 28+ no
// address on the host either. In a run with a LAN the host isn't on it at all,
// on any version. A *RangeError says what else has a LAN's range.
func (s *Sandbox) CreateNetwork(ctx context.Context, spec sandbox.NetworkSpec) (sandbox.Network, error) {
	if err := sandbox.CheckNetworkSpec(spec); err != nil {
		return sandbox.Network{}, err
	}
	if spec.Range.IsValid() && s.podman {
		return sandbox.Network{}, errPodmanLAN
	}
	s.mu.Lock()
	_, dup := s.networks[spec.Name]
	late := spec.Range.IsValid() && !s.lans && len(s.networks) > 0
	lans := s.lans || spec.Range.IsValid()
	s.mu.Unlock()
	if dup {
		return sandbox.Network{}, fmt.Errorf("network %s already exists in run %s", spec.Name, s.runID)
	}
	if late {
		return sandbox.Network{}, fmt.Errorf("network %s: a run's LANs have to come before its other networks", spec.Name)
	}
	name := sandbox.ResourceName(s.runID, spec.Name)
	opts := networkCreateOptions(spec, s.withProject(labels(s.runID, spec.Name, "")), s.isolatedGateway, lans)
	res, err := s.cli.NetworkCreate(ctx, name, opts)
	if err != nil {
		if spec.Range.IsValid() && isOverlap(err) {
			return sandbox.Network{}, rangeTaken(ctx, s.cli, spec.Range, err)
		}
		if opts.Driver == lanDriver {
			return sandbox.Network{}, fmt.Errorf("creating network %s: a lab with a LAN needs networks that Docker's computer isn't on, and this Docker can't make one (its macvlan driver): %w", spec.Name, err)
		}
		return sandbox.Network{}, fmt.Errorf("creating network %s: %w", spec.Name, err)
	}
	n := sandbox.Network{Name: spec.Name, ID: res.ID}
	s.mu.Lock()
	s.networks[spec.Name] = n
	s.lans = lans
	s.mu.Unlock()
	return n, nil
}

// StartNode implements sandbox.Sandbox. It pulls the image if it's missing.
func (s *Sandbox) StartNode(ctx context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	if spec.Role == "" {
		spec.Role = sandbox.RoleTailnetNode
	}
	if err := sandbox.CheckNodeSpec(spec); err != nil {
		return sandbox.Node{}, err
	}
	s.mu.Lock()
	_, dup := s.nodes[spec.Name]
	var unknown []string
	for _, n := range spec.Networks {
		if got, ok := s.networks[n.Name]; !ok || got.ID != n.ID {
			unknown = append(unknown, n.Name)
		}
	}
	arp := proxyARPAsItIs
	switch {
	case s.lans && s.endpointSysctls:
		arp = proxyARPOffByEndpoint
	case s.lans:
		arp = proxyARPOffByName
	}
	s.mu.Unlock()
	if dup {
		return sandbox.Node{}, fmt.Errorf("node %s already exists in run %s", spec.Name, s.runID)
	}
	if len(unknown) > 0 {
		return sandbox.Node{}, fmt.Errorf("node %s: networks not created by run %s: %s", spec.Name, s.runID, strings.Join(unknown, ", "))
	}

	if err := s.ensureImage(ctx, spec.Image); err != nil {
		return sandbox.Node{}, err
	}
	opts := createOptions(s.runID, spec, arp)
	opts.Config.Labels = s.withProject(opts.Config.Labels)
	created, err := s.cli.ContainerCreate(ctx, opts)
	if err != nil {
		return sandbox.Node{}, fmt.Errorf("creating node %s: %w", spec.Name, err)
	}
	node, err := s.finishStart(ctx, created.ID, spec, arp)
	if err != nil {
		// Don't leave a half-built node behind; Teardown would get it too.
		_, _ = s.cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		return sandbox.Node{}, err
	}
	s.mu.Lock()
	s.nodes[spec.Name] = node
	s.mu.Unlock()
	return node, nil
}

func (s *Sandbox) finishStart(ctx context.Context, id string, spec sandbox.NodeSpec, arp proxyARP) (sandbox.Node, error) {
	for _, n := range spec.Networks[1:] {
		if _, err := s.cli.NetworkConnect(ctx, n.ID, client.NetworkConnectOptions{
			Container:      id,
			EndpointConfig: endpoint(spec, n, arp),
		}); err != nil {
			return sandbox.Node{}, fmt.Errorf("connecting node %s to network %s: %w", spec.Name, n.Name, err)
		}
	}
	if len(spec.Files) > 0 {
		archive, err := tarFiles(spec.Files)
		if err != nil {
			return sandbox.Node{}, fmt.Errorf("node %s: %w", spec.Name, err)
		}
		if _, err := s.cli.CopyToContainer(ctx, id, client.CopyToContainerOptions{DestinationPath: "/", Content: archive}); err != nil {
			return sandbox.Node{}, fmt.Errorf("copying files into node %s: %w", spec.Name, err)
		}
	}
	if _, err := s.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return sandbox.Node{}, fmt.Errorf("starting node %s: %w", spec.Name, err)
	}
	inspect, err := s.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return sandbox.Node{}, fmt.Errorf("inspecting node %s: %w", spec.Name, err)
	}
	node := sandbox.Node{Name: spec.Name, ID: id, Role: spec.Role, Addrs: map[string]netip.Addr{}}
	if settings := inspect.Container.NetworkSettings; settings != nil {
		for _, n := range spec.Networks {
			if ep := settings.Networks[sandbox.ResourceName(s.runID, n.Name)]; ep != nil {
				node.Addrs[n.Name] = ep.IPAddress
			}
		}
	}
	for n, want := range spec.Addrs {
		if got := node.Addrs[n]; got != want {
			return sandbox.Node{}, fmt.Errorf("node %s has address %s on network %s, not %s", spec.Name, got, n, want)
		}
	}
	return node, nil
}

func (s *Sandbox) ensureImage(ctx context.Context, ref string) error {
	if _, err := s.cli.ImageInspect(ctx, ref); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("inspecting image %s: %w", ref, err)
	}
	pull, err := s.cli.ImagePull(ctx, ref, client.ImagePullOptions{})
	if err != nil {
		return fmt.Errorf("pulling image %s: %w", ref, err)
	}
	defer func() { _ = pull.Close() }()
	if err := pull.Wait(ctx); err != nil {
		return fmt.Errorf("pulling image %s: %w", ref, err)
	}
	return nil
}

// Exec implements sandbox.Sandbox. If ctx is cancelled first, Exec stops
// waiting and returns the error; the Docker Engine can't stop an exec'd
// process, so it runs on until the node is torn down.
func (s *Sandbox) Exec(ctx context.Context, node sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	if len(spec.Cmd) == 0 {
		return -1, errors.New("exec: no command")
	}
	s.mu.Lock()
	known, ok := s.nodes[node.Name]
	s.mu.Unlock()
	if !ok || known.ID != node.ID {
		return -1, fmt.Errorf("exec: node %s wasn't started by run %s", node.Name, s.runID)
	}
	created, err := s.cli.ExecCreate(ctx, node.ID, client.ExecCreateOptions{
		Cmd:          spec.Cmd,
		AttachStdin:  spec.Stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return -1, fmt.Errorf("exec in node %s: %w", node.Name, err)
	}
	attached, err := s.cli.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return -1, fmt.Errorf("exec in node %s: %w", node.Name, err)
	}
	defer attached.Close()

	// Closing the connection is the only way to unblock the copies.
	stop := context.AfterFunc(ctx, attached.Close)
	defer stop()

	if spec.Stdin != nil {
		go func() {
			_, _ = io.Copy(attached.Conn, spec.Stdin)
			_ = attached.CloseWrite()
		}()
	}
	stdout, stderr := orDiscard(spec.Stdout), orDiscard(spec.Stderr)
	if _, err := stdcopy.StdCopy(stdout, stderr, attached.Reader); err != nil {
		if ctx.Err() != nil {
			return -1, fmt.Errorf("exec in node %s: %w", node.Name, ctx.Err())
		}
		return -1, fmt.Errorf("exec in node %s: reading output: %w", node.Name, err)
	}
	return s.exitCode(ctx, node, created.ID)
}

// exitWait bounds how long Exec waits for the Docker Engine to record an
// exit after the command's output has closed. It's usually milliseconds;
// the bound is for a daemon that never records one.
const exitWait = 30 * time.Second

// exitCode waits for the Docker Engine to record that an exec'd process has
// exited, after its output has closed.
func (s *Sandbox) exitCode(ctx context.Context, node sandbox.Node, execID string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, exitWait)
	defer cancel()
	for {
		res, err := s.cli.ExecInspect(ctx, execID, client.ExecInspectOptions{})
		if err != nil {
			return -1, fmt.Errorf("exec in node %s: %w", node.Name, err)
		}
		if !res.Running {
			// The daemon reports a PID for every exec that started. Without
			// one, the exit code is the daemon's, not the command's: 126 for
			// a command the image doesn't have, or the client's default 0.
			if res.PID == 0 {
				return -1, fmt.Errorf("exec in node %s: the command never started (the daemon reports exit %d)", node.Name, res.ExitCode)
			}
			return res.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			return -1, fmt.Errorf("exec in node %s: waiting for its exit code: %w", node.Name, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Teardown implements sandbox.Sandbox.
func (s *Sandbox) Teardown(ctx context.Context) error {
	err := TeardownRun(ctx, s.cli, s.runID)
	if err == nil {
		s.mu.Lock()
		clear(s.networks)
		clear(s.nodes)
		s.lans = false
		s.mu.Unlock()
	}
	return err
}

// teardownPasses bounds how many times TeardownRun looks again. A node
// whose create was in flight when the run was interrupted can appear after
// the first pass has listed the run.
const teardownPasses = 5

// TeardownRun removes every container and network labelled with a run's
// ID, as `tailsuite down` does after a crash. It's idempotent. It looks
// again after each pass, until a pass finds nothing, at most
// teardownPasses times.
func TeardownRun(ctx context.Context, cli *client.Client, runID string) error {
	if err := sandbox.CheckRunID(runID); err != nil {
		return err
	}
	for pass := range teardownPasses {
		found, err := teardownPass(ctx, cli, runID)
		if err != nil || found == 0 {
			return err
		}
		if pass < teardownPasses-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return fmt.Errorf("run %s: still finding nodes or networks after %d passes", runID, teardownPasses)
}

// teardownPass removes what it finds of a run, and says how much it found.
func teardownPass(ctx context.Context, cli *client.Client, runID string) (int, error) {
	filter := client.Filters{}.Add("label", sandbox.LabelRun+"="+runID)
	var errs []error

	containers, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filter})
	if err != nil {
		return 0, fmt.Errorf("listing run %s's nodes: %w", runID, err)
	}
	for _, c := range containers.Items {
		if _, err := cli.ContainerRemove(ctx, c.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil && !gone(err) {
			errs = append(errs, fmt.Errorf("removing node %s: %w", c.Labels[sandbox.LabelName], err))
		}
	}

	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{Filters: filter})
	if err != nil {
		return 0, errors.Join(append(errs, fmt.Errorf("listing run %s's networks: %w", runID, err))...)
	}
	for _, n := range networks.Items {
		if _, err := cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{}); err != nil && !gone(err) {
			errs = append(errs, fmt.Errorf("removing network %s: %w", n.Labels[sandbox.LabelName], err))
		}
	}
	return len(containers.Items) + len(networks.Items), errors.Join(errs...)
}

// Runs lists the IDs of runs that still have containers or networks.
func Runs(ctx context.Context, cli *client.Client) ([]string, error) {
	return runs(ctx, cli, client.Filters{}.Add("label", sandbox.LabelRun))
}

// RunsOf lists the runs of one project that still have containers or
// networks.
func RunsOf(ctx context.Context, cli *client.Client, project string) ([]string, error) {
	if project == "" {
		return nil, errors.New("docker: RunsOf needs a project")
	}
	return runs(ctx, cli, client.Filters{}.Add("label", sandbox.LabelRun).Add("label", sandbox.LabelProject+"="+project))
}

func runs(ctx context.Context, cli *client.Client, filter client.Filters) ([]string, error) {
	seen := map[string]bool{}
	containers, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filter})
	if err != nil {
		return nil, fmt.Errorf("listing lab nodes: %w", err)
	}
	for _, c := range containers.Items {
		seen[c.Labels[sandbox.LabelRun]] = true
	}
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{Filters: filter})
	if err != nil {
		return nil, fmt.Errorf("listing lab networks: %w", err)
	}
	for _, n := range networks.Items {
		seen[n.Labels[sandbox.LabelRun]] = true
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// gone reports an error that means the resource is already removed, or
// being removed.
func gone(err error) bool {
	return cerrdefs.IsNotFound(err) || (cerrdefs.IsConflict(err) && strings.Contains(err.Error(), "already in progress"))
}

// withProject adds the project's label, if the sandbox has one.
func (s *Sandbox) withProject(l map[string]string) map[string]string {
	if s.project != "" {
		l[sandbox.LabelProject] = s.project
	}
	return l
}

func labels(runID, name string, role sandbox.Role) map[string]string {
	l := map[string]string{sandbox.LabelRun: runID, sandbox.LabelName: name}
	if role != "" {
		l[sandbox.LabelRole] = string(role)
	}
	return l
}

// proxyARP is whether a node may answer for another's address, and how Docker is
// told. A container starts with the host's setting. With it on, a router whose
// tunnel has a route to the lab's own network answers there for a node that's
// gone, and takes its packets (0068). The kernel does it where either the
// interface's setting or the one for all of them is on.
type proxyARP int

const (
	// proxyARPAsItIs is for a run without a LAN: nothing is said about it.
	proxyARPAsItIs proxyARP = iota
	// proxyARPOffByName is for engines before Docker 27. They make a node's
	// interfaces first, eth0 and on, and the default doesn't reach those.
	proxyARPOffByName
	// proxyARPOffByEndpoint is for the others.
	proxyARPOffByEndpoint
)

// endpointSysctls is the endpoint's option for settings of its own interface,
// whose name Docker puts in for IFNAME.
const endpointSysctls = "com.docker.network.endpoint.sysctls"

// createOptions is the container a node spec asks for. A tailnet node gets
// the TUN device and NET_ADMIN, and TS_USERSPACE=false for the official
// image. A machine on a LAN gets no capability at all: Docker lets a process
// without any listen on every port, and the kernel answers pings.
func createOptions(runID string, spec sandbox.NodeSpec, arp proxyARP) client.ContainerCreateOptions {
	env := map[string]string{}
	for k, v := range spec.Env {
		env[k] = v
	}
	memory := spec.Memory
	if memory == 0 {
		memory = sandbox.DefaultNodeMemory
	}
	// An init process (docker-init) as PID 1 reaps orphaned processes, such
	// as those exec'd commands leave, and passes signals on.
	withInit := true
	host := &container.HostConfig{
		Init:      &withInit,
		Resources: container.Resources{Memory: memory, MemorySwap: memory},
	}
	if spec.Resolver.IsValid() {
		host.DNS = []netip.Addr{spec.Resolver}
	}
	// /proc/sys is read-only in the node, whatever its capabilities, so these
	// are given when it's created.
	sysctls := map[string]string{}
	if spec.Forward {
		sysctls["net.ipv4.ip_forward"] = "1"
	}
	if arp != proxyARPAsItIs {
		// The default is for an interface that comes later, such as the tunnel.
		sysctls["net.ipv4.conf.all.proxy_arp"] = "0"
		sysctls["net.ipv4.conf.default.proxy_arp"] = "0"
	}
	if arp == proxyARPOffByName {
		for i := range spec.Networks {
			sysctls[fmt.Sprintf("net.ipv4.conf.eth%d.proxy_arp", i)] = "0"
		}
	}
	if len(sysctls) > 0 {
		host.Sysctls = sysctls
	}
	switch spec.Role {
	case sandbox.RoleMachine:
		host.CapDrop = []string{"ALL"}
	case sandbox.RoleTailnetNode:
		env["TS_USERSPACE"] = "false"
		host.CapAdd = []string{"NET_ADMIN"}
		host.Devices = []container.DeviceMapping{{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"}}
	}
	first := spec.Networks[0]
	return client.ContainerCreateOptions{
		Name: sandbox.ResourceName(runID, spec.Name),
		Config: &container.Config{
			Hostname:   spec.Name,
			Image:      spec.Image,
			Env:        envList(env),
			Entrypoint: spec.Entrypoint,
			Cmd:        spec.Cmd,
			Labels:     labels(runID, spec.Name, spec.Role),
		},
		HostConfig: host,
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			first.ID: endpoint(spec, first, arp),
		}},
	}
}

// endpoint is how a node joins a network: under its own name, and at the
// address the spec has for it, if any.
func endpoint(spec sandbox.NodeSpec, n sandbox.Network, arp proxyARP) *network.EndpointSettings {
	ep := &network.EndpointSettings{Aliases: []string{spec.Name}}
	if addr, ok := spec.Addrs[n.Name]; ok {
		ep.IPAMConfig = &network.EndpointIPAMConfig{IPv4Address: addr}
	}
	if arp == proxyARPOffByEndpoint {
		ep.DriverOpts = map[string]string{endpointSysctls: "net.ipv4.conf.IFNAME.proxy_arp=0"}
	}
	return ep
}

func envList(env map[string]string) []string {
	list := make([]string, 0, len(env))
	for k, v := range env {
		list = append(list, k+"="+v)
	}
	slices.Sort(list)
	return list
}

// tarFiles packs files into a tar archive to extract at /. It holds no
// directory entries: Docker would apply their mode and owner to a directory
// that already exists, such as /tmp. Docker creates missing parents itself,
// root-owned with mode 0755, and leaves existing ones alone.
func tarFiles(files []sandbox.File) (io.Reader, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		name := strings.TrimPrefix(path.Clean(f.Path), "/")
		if name == "" || name == "." {
			return nil, fmt.Errorf("file path %q names no file", f.Path)
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     int64(f.Mode.Perm()),
			Size:     int64(len(f.Content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return &buf, nil
}

func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}
