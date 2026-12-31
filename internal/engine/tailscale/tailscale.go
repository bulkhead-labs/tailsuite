// Package tailscale is the Tailscale throwaway-tailnet engine (decisions
// 0002, 0016, 0021, 0043). Each run creates an API-only tailnet named
// tailsuite-<runID>, configures it through the Tailscale API, joins real
// tailscaled nodes with tagged ephemeral keys, applies the lowered policy
// through OpenTofu from tailsuite's own run directory, waits for the
// markers and every expected peer, and always deletes the tailnet on the
// way out.
//
// API-only tailnets have no human users, so every model user becomes one
// deterministic tag (decision 0043); the hard cases are #21.
package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// Name is the engine's name in lab.yaml's profiles and --engine.
const Name = "tailscale"

// The client image is pinned by digest, the same one headscale's engine
// uses (research 0006: tailscale/tailscale:v1.102.5). Tailscale exposes
// no control-plane version, so Version names the engine.
const (
	TailscaleVersion = "1.102.5"
	TailscaleImage   = "tailscale/tailscale:v1.102.5@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065"
	VersionString    = "tailscale API-only"
)

// CheckTag is the tag the 0021 empty-grants validation check adds to its
// copy; a policy that already defines it is REFUSED.
const CheckTag = "tag:tailsuite-check"

// DefaultWait bounds how long an apply may take to reach every node.
// Research 0006 measured joins of 5–14 s, policy propagation up to 6.3 s
// and slow API calls; 60 s is slower than headscale's 30 s.
var DefaultWait = engine.Wait{Bound: 60 * time.Second, Poll: 500 * time.Millisecond}

const (
	joinTimeout = 90 * time.Second
	pinTimeout  = 30 * time.Second
)

// stateDir is where an SSH server's node keeps its host keys.
const stateDir = "/var/lib/tailscale"

// Config configures the engine.
type Config struct {
	// Sandbox runs the lab. Start creates everything in it, and the lab's
	// Teardown tears it down.
	Sandbox sandbox.Sandbox
	// Agent is the node agent's binary, for the Docker host's Linux
	// architecture (#52 embeds it).
	Agent []byte
	// Org is the test organization's OAuth client with the tailnets
	// scope. The CLI reads it from TAILSCALE_OAUTH_CLIENT_ID/SECRET.
	Org OAuthClient
	// ProjectDir is the project folder whose tofu/ is checked and whose
	// .tailsuite/run-<id>/ the engine creates. Never the user's tofu/.
	ProjectDir string
	// Tofu is the OpenTofu binary; empty means "tofu".
	Tofu string
	// HTTPClient overrides the API HTTP client, for tests. Each request
	// has its own bounded context regardless.
	HTTPClient *http.Client
	// BaseURL overrides https://api.tailscale.com, for tests.
	BaseURL string
	// Wait bounds the readiness wait. Zero means DefaultWait.
	Wait engine.Wait
}

// Engine is the Tailscale throwaway-tailnet engine.
type Engine struct {
	cfg Config
}

// New returns the engine.
func New(cfg Config) *Engine {
	if cfg.Wait.Bound == 0 {
		cfg.Wait = DefaultWait
	}
	if cfg.Tofu == "" {
		cfg.Tofu = "tofu"
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &Engine{cfg: cfg}
}

var _ engine.Engine = (*Engine)(nil)

// Name returns "tailscale".
func (e *Engine) Name() string { return Name }

// Version names the engine. Tailscale exposes no control-plane version.
func (e *Engine) Version() string { return VersionString }

// Capabilities returns the Tailscale engine's rows of the matrix.
func (e *Engine) Capabilities() engine.Capabilities { return slices.Clone(capabilities) }

// Start brings up the lab and returns once it's ready. If it fails, it
// tears down what it made, including the throwaway tailnet.
func (e *Engine) Start(ctx context.Context, plan engine.LabPlan, l engine.Lowering) (_ engine.Lab, err error) {
	lab, err := e.newLab(plan, l)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandbox.TeardownTimeout)
			defer cancel()
			err = errors.Join(err, lab.Teardown(tctx))
		}
	}()
	if err := lab.start(ctx, plan, l.Policy, e.cfg.Agent); err != nil {
		return nil, err
	}
	return lab, nil
}

// newLab checks what a lab needs before anything is started.
func (e *Engine) newLab(plan engine.LabPlan, l engine.Lowering) (*Lab, error) {
	if l.Engine != Name {
		return nil, fmt.Errorf("tailscale: a lowering for %q", l.Engine)
	}
	if err := l.Err(); err != nil {
		return nil, err
	}
	if err := checkPlan(plan); err != nil {
		return nil, err
	}
	if e.cfg.Sandbox == nil || len(e.cfg.Agent) == 0 {
		return nil, errors.New("tailscale: the engine needs a sandbox and the node agent")
	}
	if err := sandbox.CheckRunID(e.cfg.Sandbox.RunID()); err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	if strings.TrimSpace(e.cfg.ProjectDir) == "" {
		return nil, errors.New("tailscale: the engine needs the project directory for its tofu run directory")
	}
	org, err := NewOrgAPI(e.cfg.BaseURL, e.cfg.HTTPClient, e.cfg.Org)
	if err != nil {
		return nil, err
	}
	lans, err := engine.PlanLANs(plan.LANs)
	if err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	return &Lab{
		lans:       lans,
		sb:         e.cfg.Sandbox,
		wait:       e.cfg.Wait,
		org:        org,
		tofuBin:    e.cfg.Tofu,
		projectDir: e.cfg.ProjectDir,
		deviceIDs:  map[string]string{},
	}, nil
}

func checkPlan(plan engine.LabPlan) error {
	if len(plan.Devices) == 0 {
		return errors.New("tailscale: the plan has no devices")
	}
	var errs []error
	seen := map[string]bool{}
	pins := map[string]string{}
	for _, d := range plan.Devices {
		switch {
		case d.Name == ResolverName:
			errs = append(errs, fmt.Errorf("tailscale: a device can't be named %s, which is the lab's name server", ResolverName))
		case seen[d.Name]:
			errs = append(errs, fmt.Errorf("tailscale: device %s twice", d.Name))
		case d.User == "" && len(d.Tags) == 0:
			errs = append(errs, fmt.Errorf("tailscale: device %s has neither a user nor tags", d.Name))
		}
		if err := sandbox.CheckName(d.Name); err != nil {
			errs = append(errs, fmt.Errorf("tailscale: device %w", err))
		}
		if d.IPv4 != "" {
			a, err := netip.ParseAddr(d.IPv4)
			if err != nil || !a.Is4() || !netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
				errs = append(errs, fmt.Errorf("tailscale: device %s: pinned address %q isn't a Tailscale IPv4 address", d.Name, d.IPv4))
			} else if other, ok := pins[d.IPv4]; ok {
				errs = append(errs, fmt.Errorf("tailscale: devices %s and %s share pinned address %s", other, d.Name, d.IPv4))
			}
			pins[d.IPv4] = d.Name
		}
		seen[d.Name] = true
	}
	if plan.Internet != nil {
		errs = append(errs, errors.New("tailscale: this engine builds no exit node yet (#249)"))
	}
	for _, l := range plan.LANs {
		if !seen[l.Router] {
			errs = append(errs, fmt.Errorf("tailscale: the router of the LAN %s, %s, isn't in the plan", l.Name, l.Router))
		}
		for _, m := range l.Machines {
			if m.Name == ResolverName {
				errs = append(errs, fmt.Errorf("tailscale: a machine can't be named %s, which is the lab's name server", ResolverName))
			}
		}
	}
	return errors.Join(errs...)
}

// Lab is a running Tailscale lab.
type Lab struct {
	sb         sandbox.Sandbox
	wait       engine.Wait
	org        *OrgAPI
	client     *TailnetAPI
	tailnet    Tailnet
	tofuBin    string
	projectDir string
	runDir     *tofu.Run

	nodes     []engine.Node
	deviceIDs map[string]string
	marker    uint16 // the last apply's marker port

	lans []engine.LAN
	// machines are the LANs' machines, and served those with a route that's on.
	machines []engine.LANNode
	served   []engine.Served
	// machineMarker is the port of the markers for machines, or zero.
	machineMarker uint16

	mu      sync.Mutex
	applied []byte
}

var _ engine.Lab = (*Lab)(nil)

// Nodes returns the lab's tailnet nodes, in the plan's order.
func (l *Lab) Nodes() []engine.Node { return slices.Clone(l.nodes) }

// Marker is the readiness marker port of the policy this lab applied.
func (l *Lab) Marker() uint16 { return l.marker }

// MachineMarker is the port of its markers for machines behind routers, or zero.
func (l *Lab) MachineMarker() uint16 { return l.machineMarker }

// Teardown deletes the throwaway tailnet, removes the tofu run directory
// and tears down the sandbox. It's idempotent: a 404 deleting the tailnet
// means it's already gone.
func (l *Lab) Teardown(ctx context.Context) error {
	var errs []error
	if l.client != nil {
		if err := l.client.DeleteTailnet(ctx); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		} else if err == nil || IsNotFound(err) {
			l.client = nil
		}
	}
	if l.runDir != nil {
		if err := l.runDir.Remove(); err != nil {
			errs = append(errs, fmt.Errorf("tailscale: removing the tofu run directory: %w", err))
		} else {
			l.runDir = nil
		}
	}
	if l.sb != nil {
		if err := l.sb.Teardown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (l *Lab) start(ctx context.Context, plan engine.LabPlan, lowered, agentBinary []byte) error {
	runID := l.sb.RunID()
	name := "tailsuite-" + runID
	tailnet, err := l.org.CreateTailnet(ctx, name)
	if err != nil {
		return err
	}
	l.tailnet = tailnet
	client, err := l.org.TailnetClient(*tailnet.OAuthClient, tailnet.ID)
	if err != nil {
		return err
	}
	l.client = client

	if empty, err := EmptyGrantsShape(lowered); err != nil {
		return fmt.Errorf("tailscale: reading the lowered policy: %w", err)
	} else if empty {
		if err := l.checkEmptyGrants(ctx, lowered); err != nil {
			return err
		}
	}

	bootstrap, err := BootstrapPolicy(plan, lowered)
	if err != nil {
		return fmt.Errorf("tailscale: building the bootstrap policy: %w", err)
	}
	if err := client.SetPolicy(ctx, bootstrap); err != nil {
		return err
	}

	if err := l.startNodes(ctx, plan, agentBinary); err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}

	// Join every node at once; research 0006 measured 5–14 s each.
	errs := make([]error, len(plan.Devices))
	var wg sync.WaitGroup
	for i, d := range plan.Devices {
		wg.Go(func() { errs[i] = l.join(ctx, i, d, plan.HasRoutes()) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := engine.CheckGuards(ctx, l.sb, l.nodes, l.lans); err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	if err := l.pinAndIdentify(ctx, plan); err != nil {
		return err
	}

	// Prepare the OpenTofu run directory with fresh readiness markers,
	// then apply the engine's copy through the provider.
	current := make([]engine.Netmap, len(l.nodes))
	for i, n := range l.nodes {
		nm, err := l.Netmap(ctx, n)
		if err != nil {
			return err
		}
		current[i] = nm
	}
	port, err := engine.NewMarkerPort(current)
	if err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	var machinePort uint16
	if len(l.served) > 0 {
		if machinePort, err = engine.NewMarkerPort(current, port); err != nil {
			return fmt.Errorf("tailscale: %w", err)
		}
	}
	marked, err := withMarkers(lowered, port, plan.Devices, machinePort, l.served)
	if err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	runDir, err := tofu.PrepareRun(l.projectDir, runID, marked, tofu.Lab{
		Tailnet: tailnet.ID,
		BaseURL: l.org.BaseURL(),
	})
	if err != nil {
		return fmt.Errorf("tailscale: preparing the tofu run directory: %w", err)
	}
	l.runDir = runDir
	l.marker, l.machineMarker = port, machinePort
	l.mu.Lock()
	l.applied = marked
	l.mu.Unlock()
	applyEnv := runDir.Env(os.Environ(), tofu.Credentials{
		ClientID:     tailnet.OAuthClient.ID,
		ClientSecret: tailnet.OAuthClient.Secret,
	})
	if err := runDir.Apply(ctx, l.tofuBin, applyEnv); err != nil {
		return fmt.Errorf("tailscale: applying the policy with OpenTofu: %w", err)
	}
	if err := l.verifyTags(ctx, plan); err != nil {
		return err
	}
	if err := l.WaitReady(ctx, port); err != nil {
		return err
	}
	return nil
}

// withMarkers adds the markers of the apply to the engine's copy: on port the
// filter's, and one for the devices that run an SSH server, and on machinePort one
// for each machine behind a router whose route is on.
func withMarkers(lowered []byte, port uint16, devices []engine.PlanDevice, machinePort uint16, served []engine.Served) ([]byte, error) {
	marked, _, err := engine.WithMarker(lowered, port)
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, d := range devices {
		if d.SSH {
			servers = append(servers, tagsFor(d)[0])
		}
	}
	if marked, _, err = engine.WithSSHMarker(marked, port, servers); err != nil {
		return nil, err
	}
	marked, _, err = engine.WithMachineMarkers(marked, machinePort, served)
	return marked, err
}

// tailscaledEntrypoint is a tailnet node's entrypoint (0020): the node
// agent runs real tailscaled in kernel TUN mode with no log uploads
// (research 0006). An SSH server also gets a directory for its host keys, as
// on headscale: with none, it takes connections and never says a word. It's a
// function so its exact arguments are unit-tested.
func tailscaledEntrypoint(d engine.PlanDevice) []string {
	args := []string{"tailscaled", "--state=mem:", "--tun=" + engine.TailnetInterface, "--no-logs-no-support"}
	if d.SSH {
		args = append(args, "--statedir="+stateDir)
	}
	return control.Entrypoint(d.Name, args...)
}

// joinArgs is the tailscale up command for one node. The auth key travels
// only on stdin (--auth-key=file:/dev/stdin), never in args or env. An SSH
// server is one from here on: once a node has a network map, its client refuses
// to become one unless the tailnet lets it. In a lab with routes, every device
// takes the ones that the policy gives it.
func joinArgs(d engine.PlanDevice, routes bool) []string {
	args := []string{
		"tailscale", "up",
		"--auth-key=file:/dev/stdin",
		"--hostname=" + d.Name,
		"--accept-dns=false",
		"--accept-routes=" + strconv.FormatBool(routes),
		"--timeout=" + joinTimeout.String(),
	}
	if own := engine.IPv4Routes(d.Routes.Advertised); len(own) > 0 {
		args = append(args, "--advertise-routes="+engine.JoinRoutes(own))
	}
	if d.SSH {
		args = append(args, "--ssh")
	}
	return args
}

func (l *Lab) join(ctx context.Context, i int, d engine.PlanDevice, routes bool) error {
	node := l.nodes[i]
	ctx, cancel := context.WithTimeout(ctx, joinTimeout)
	defer cancel()
	tags := tagsFor(d)
	key, err := l.client.CreateAuthKey(ctx, AuthKeyRequest{Tags: tags, Expiry: 15 * time.Minute, Description: "tailsuite lab node " + d.Name})
	if err != nil {
		return fmt.Errorf("tailscale: an auth key for %s: %w", d.Name, err)
	}
	if _, err := l.run(ctx, node.Sandbox, []byte(key), joinArgs(d, routes)...); err != nil {
		return fmt.Errorf("tailscale: joining %s: %s", d.Name, redact(err.Error(), key))
	}
	if err := sandbox.CheckKernelTUN(ctx, l.sb, node.Sandbox, engine.TailnetInterface); err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	if err := control.Check(ctx, l.sb, node.Sandbox); err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	nm, err := l.Netmap(ctx, node)
	if err != nil {
		return err
	}
	var addr4, addr6 netip.Addr
	for _, a := range nm.Self {
		switch {
		case a.Is4():
			addr4 = a
		case a.Is6():
			addr6 = a
		}
	}
	if !addr4.IsValid() {
		return fmt.Errorf("tailscale: node %s has no tailnet IPv4 address", d.Name)
	}
	l.nodes[i].IPv4 = addr4
	l.nodes[i].IPv6 = addr6
	return nil
}

// tagsFor are a device's tags in the lab, sorted: its own, or its owner's.
func tagsFor(d engine.PlanDevice) []string {
	if len(d.Tags) > 0 {
		out := slices.Clone(d.Tags)
		slices.Sort(out)
		return out
	}
	return []string{TagForUser(d.User)}
}

// pinAndIdentify finds each node's device in the API by its tailnet IPv4
// address, records its ID, and pins the address the plan asks for.
func (l *Lab) pinAndIdentify(ctx context.Context, plan engine.LabPlan) error {
	for i, d := range plan.Devices {
		node := &l.nodes[i]
		devices, err := l.client.ListDevices(ctx)
		if err != nil {
			return err
		}
		dev, err := deviceByAddr(devices, node.IPv4)
		if err != nil {
			return fmt.Errorf("tailscale: finding node %s's device: %w", d.Name, err)
		}
		id := deviceID(dev)
		l.deviceIDs[d.Name] = id
		if d.IPv4 == "" {
			continue
		}
		if err := l.client.SetDeviceIPv4(ctx, id, d.IPv4); err != nil {
			return err
		}
		pin, err := netip.ParseAddr(d.IPv4)
		if err != nil {
			return fmt.Errorf("tailscale: device %s pinned address %q: %w", d.Name, d.IPv4, err)
		}
		if err := l.waitAddr(ctx, node.Name, pin); err != nil {
			return err
		}
		node.IPv4 = pin
	}
	return nil
}

func (l *Lab) waitAddr(ctx context.Context, name string, want netip.Addr) error {
	ctx, cancel := context.WithTimeout(ctx, pinTimeout)
	defer cancel()
	var node engine.Node
	for _, n := range l.nodes {
		if n.Name == name {
			node = n
			break
		}
	}
	for {
		nm, err := l.Netmap(ctx, node)
		if err != nil {
			return err
		}
		if slices.Contains(nm.Self, want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("tailscale: node %s's netmap didn't show pinned address %s within %s: %w", name, want, pinTimeout, ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func deviceByAddr(devices []Device, addr netip.Addr) (Device, error) {
	var found []Device
	for _, d := range devices {
		for _, s := range d.Addresses {
			a, err := netip.ParseAddr(s)
			if err != nil {
				if p, perr := netip.ParsePrefix(s); perr == nil {
					a = p.Addr()
				} else {
					continue
				}
			}
			if a == addr {
				found = append(found, d)
				break
			}
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return Device{}, fmt.Errorf("the API lists no device with address %s", addr)
	default:
		return Device{}, fmt.Errorf("the API lists %d devices with address %s", len(found), addr)
	}
}

func deviceID(d Device) string {
	if d.NodeID != "" {
		return d.NodeID
	}
	return d.ID
}

func (l *Lab) verifyTags(ctx context.Context, plan engine.LabPlan) error {
	devices, err := l.client.ListDevices(ctx)
	if err != nil {
		return err
	}
	byID := map[string]Device{}
	for _, d := range devices {
		byID[deviceID(d)] = d
	}
	var errs []error
	for _, p := range plan.Devices {
		id := l.deviceIDs[p.Name]
		dev, ok := byID[id]
		if !ok {
			errs = append(errs, fmt.Errorf("tailscale: node %s's device %s isn't in the API's list after tofu apply", p.Name, id))
			continue
		}
		want := tagsFor(p)
		got := slices.Clone(dev.Tags)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			errs = append(errs, fmt.Errorf("tailscale: node %s's device %s has tags %v, want %v (a stale same-name device?)", p.Name, id, got, want))
		}
	}
	return errors.Join(errs...)
}

// Attach reopens a running lab another process started, such as one
// `tailsuite up` holds. nodes are the sandbox's nodes; plan is the one the lab
// was started with. It is read-only: no tailnet credentials are on disk, so it
// uses the ports of the lab's markers for StillHolds, and can't apply a new
// policy or turn a route on or off.
func (e *Engine) Attach(ctx context.Context, nodes []sandbox.Node, plan engine.LabPlan, marker, machineMarker uint16) (*Lab, error) {
	if e.cfg.Sandbox == nil {
		return nil, errors.New("tailscale: the engine needs a sandbox")
	}
	if marker == 0 {
		return nil, fmt.Errorf("tailscale: run %s has no recorded readiness marker", e.cfg.Sandbox.RunID())
	}
	devices := plan.Devices
	byName := map[string]sandbox.Node{}
	for _, n := range nodes {
		byName[n.Name] = n
	}
	lab := &Lab{sb: e.cfg.Sandbox, wait: e.cfg.Wait, marker: marker, machineMarker: machineMarker}
	for _, d := range devices {
		n, ok := byName[d.Name]
		if !ok || n.Role != sandbox.RoleTailnetNode {
			return nil, fmt.Errorf("tailscale: run %s has no node %s", e.cfg.Sandbox.RunID(), d.Name)
		}
		node := engine.Node{Name: d.Name, Sandbox: n, SSH: d.SSH}
		nm, err := lab.Netmap(ctx, node)
		if err != nil {
			return nil, err
		}
		for _, a := range nm.Self {
			switch {
			case a.Is4():
				node.IPv4 = a
			case a.Is6():
				node.IPv6 = a
			}
		}
		if !node.IPv4.IsValid() {
			return nil, fmt.Errorf("tailscale: node %s has no tailnet IPv4 address", d.Name)
		}
		lab.nodes = append(lab.nodes, node)
	}
	for _, n := range nodes {
		if n.Role == sandbox.RoleTailnetNode && !slices.ContainsFunc(devices, func(d engine.PlanDevice) bool { return d.Name == n.Name }) {
			return nil, fmt.Errorf("tailscale: run %s has a node %s the plan doesn't", e.cfg.Sandbox.RunID(), n.Name)
		}
	}
	lans, err := engine.PlanLANs(plan.LANs)
	if err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	if err := lab.withLANs(plan, lans, nodes); err != nil {
		return nil, fmt.Errorf("tailscale: run %s: %w", e.cfg.Sandbox.RunID(), err)
	}
	if len(lab.served) > 0 && machineMarker == 0 {
		return nil, fmt.Errorf("tailscale: run %s has no recorded marker for the machines behind its routers", e.cfg.Sandbox.RunID())
	}
	if err := engine.CheckGuards(ctx, lab.sb, lab.nodes, lans); err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	return lab, nil
}

// run runs a command in a node and returns its stdout. A non-zero exit is
// an error carrying its redacted stderr.
func (l *Lab) run(ctx context.Context, n sandbox.Node, stdin []byte, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	spec := sandbox.ExecSpec{Cmd: args, Stdout: &stdout, Stderr: &stderr}
	if stdin != nil {
		spec.Stdin = bytes.NewReader(stdin)
	}
	code, err := l.sb.Exec(ctx, n, spec)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, &execError{cmd: args[0] + " " + strings.Join(redactArgs(args[1:]), " "), code: code, stderr: redact(strings.TrimSpace(stderr.String()))}
	}
	return stdout.Bytes(), nil
}

type execError struct {
	cmd    string
	code   int
	stderr string
}

func (e *execError) Error() string {
	return fmt.Sprintf("%s exited %d: %s", e.cmd, e.code, e.stderr)
}

func redactArgs(args []string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		if strings.Contains(a, "auth-key=") && !strings.HasSuffix(a, "file:/dev/stdin") {
			out[i] = "--auth-key=REDACTED"
		}
	}
	return out
}

// Netmap reads a node's network map. Tailscale's cloud control plane can
// leave SelfNode.HomeDERP (and a peer's HomeDERP) at zero; magicsock's
// home DERP is the Relay region code in `tailscale status --json`. When
// a HomeDERP is zero, read status too and fill in the relay regions and
// online state it reports.
func (l *Lab) Netmap(ctx context.Context, n engine.Node) (engine.Netmap, error) {
	out, err := l.run(ctx, n.Sandbox, nil, "tailscale", "debug", "netmap")
	if err != nil {
		return engine.Netmap{}, fmt.Errorf("tailscale: node %s's netmap: %w", n.Name, err)
	}
	nm, err := engine.ParseNetmap(out)
	if err != nil {
		return engine.Netmap{}, err
	}
	if !needsRelay(nm) {
		return nm, nil
	}
	status, err := l.run(ctx, n.Sandbox, nil, "tailscale", "status", "--json")
	if err != nil {
		return engine.Netmap{}, fmt.Errorf("tailscale: node %s's status: %w", n.Name, err)
	}
	if err := applyStatus(&nm, status); err != nil {
		return engine.Netmap{}, fmt.Errorf("tailscale: node %s's status: %w", n.Name, err)
	}
	return nm, nil
}

// needsRelay says whether any HomeDERP the readiness wait needs is zero,
// so reading `tailscale status --json` for its Relay region codes is
// worthwhile.
func needsRelay(nm engine.Netmap) bool {
	if nm.SelfHomeDERP == 0 {
		return true
	}
	return slices.ContainsFunc(nm.Peers, func(p engine.Peer) bool { return p.HomeDERP == 0 })
}

// CompiledFilter is the packet filter the node's tailscaled holds.
func (l *Lab) CompiledFilter(ctx context.Context, n engine.Node) (engine.Filter, error) {
	nm, err := l.Netmap(ctx, n)
	if err != nil {
		return engine.Filter{}, err
	}
	return nm.Filter, nil
}

// SSHServer is what the node's client says of its SSH server.
func (l *Lab) SSHServer(ctx context.Context, n engine.Node) (engine.SSHServer, error) {
	prefs, err := l.run(ctx, n.Sandbox, nil, "tailscale", "debug", "prefs")
	if err != nil {
		return engine.SSHServer{}, fmt.Errorf("tailscale: node %s's preferences: %w", n.Name, err)
	}
	nm, err := l.Netmap(ctx, n)
	if err != nil {
		return engine.SSHServer{}, err
	}
	s, err := engine.ReadSSHServer(prefs, nm, l.marker)
	if err != nil {
		return engine.SSHServer{}, fmt.Errorf("tailscale: node %s: %w", n.Name, err)
	}
	return s, nil
}

// WaitReady waits, bounded, for every node to show the apply whose marker
// is on port and for every expected peer to be reachable, and in a lab with LANs,
// for each machine too.
func (l *Lab) WaitReady(ctx context.Context, port uint16) error {
	read := func(ctx context.Context, i int) (engine.Netmap, error) {
		return l.Netmap(ctx, l.nodes[i])
	}
	if len(l.served) == 0 {
		return engine.WaitReady(ctx, l.nodes, read, port, l.wait)
	}
	return engine.WaitRoutes(ctx, l.nodes, read, port, l.lacks, l.wait, l.served, func(ctx context.Context, n engine.Node, to []netip.Addr) (netip.Addr, error) {
		return engine.Unsent(ctx, l.sb, n.Sandbox, to)
	})
}

// StillHolds checks that every node still holds the policy this lab's
// apply set, by its readiness markers, and that each machine's router still has
// its route on and forwards. On an attached lab no API call is made: what the
// nodes hold is the only proof available without credentials.
func (l *Lab) StillHolds(ctx context.Context) error {
	if l.marker == 0 {
		return errors.New("tailscale: nothing was applied through this lab")
	}
	for _, n := range l.nodes {
		nm, err := l.Netmap(ctx, n)
		if err != nil {
			return err
		}
		if n.SSH && nm.SSH.Unreadable != nil {
			return fmt.Errorf("tailscale: node %s: %w", n.Name, nm.SSH.Unreadable)
		}
		if nm.Lacks(n, l.marker) != "" {
			return fmt.Errorf("node %s no longer holds this run's policy: another process applied one to the lab", n.Name)
		}
		asked := false
		for _, s := range l.served {
			if s.Router != n.Name {
				continue
			}
			if why := l.lacks(nm, s); why != "" {
				return fmt.Errorf("node %s no longer serves %s: %s", n.Name, s.Name, why)
			}
			if !asked {
				asked = true
				if err := engine.CheckGuard(ctx, l.sb, n.Sandbox, l.lans); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// EmptyGrantsShape says whether a lowered policy has a grants section
// that's an empty list and no acls section: the shape 0021 requires
// Tailscale's reading of to be checked first.
func EmptyGrantsShape(pol []byte) (bool, error) {
	f, err := policy.Parse(pol)
	if err != nil {
		return false, err
	}
	_, hasACLs := f.FilePointer("/acls")
	_, hasGrants := f.FilePointer("/grants")
	return hasGrants && !hasACLs && len(f.Policy.Grants) == 0, nil
}

// ValidateCopy builds the 0021 copy: without the policy's own tests and
// sshTests, with its own tag in tagOwners, and one deny test from that
// tag to itself on port 1. A policy that already defines the tag is
// REFUSED.
func ValidateCopy(pol []byte) ([]byte, error) {
	f, err := policy.Parse(pol)
	if err != nil {
		return nil, err
	}
	if _, ok := f.Policy.TagOwners[CheckTag]; ok {
		ptr := "/tagOwners/" + escape(CheckTag)
		if p, ok := f.FilePointer("/tagOwners"); ok {
			ptr = p + "/" + escape(CheckTag)
		}
		return nil, &engine.Refusal{Engine: Name, Capability: engine.GrantsACLs, Pointer: ptr,
			Reason: "the empty-grants validation check needs " + CheckTag + ", and the policy already defines it"}
	}
	var ops []engine.PatchOp
	if p, ok := f.FilePointer("/sshTests"); ok {
		ops = append(ops, engine.PatchOp{Op: "remove", Path: p, Note: "the validation copy leaves out the policy's sshTests"})
	}
	if p, ok := f.FilePointer("/tests"); ok {
		ops = append(ops, engine.PatchOp{Op: "remove", Path: p, Note: "the validation copy leaves out the policy's tests"})
	}
	if p, ok := f.FilePointer("/tagOwners"); ok {
		ops = append(ops, engine.PatchOp{Op: "add", Path: p + "/" + escape(CheckTag), Value: json.RawMessage("[]"),
			Note: "the 0021 check's own tag, owned by the tailnet's all-scope client"})
	} else {
		v, _ := json.Marshal(map[string][]string{CheckTag: {}})
		ops = append(ops, engine.PatchOp{Op: "add", Path: "/tagOwners", Value: v,
			Note: "the 0021 check's own tag, owned by the tailnet's all-scope client"})
	}
	test, _ := json.Marshal([]map[string]any{{
		"src":  CheckTag,
		"deny": []string{CheckTag + ":1"},
	}})
	ops = append(ops, engine.PatchOp{Op: "add", Path: "/tests", Value: test,
		Note: "the 0021 deny test from the check tag to itself on port 1"})
	out, err := engine.ApplyPatch(pol, ops)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (l *Lab) checkEmptyGrants(ctx context.Context, lowered []byte) error {
	cp, err := ValidateCopy(lowered)
	if err != nil {
		return err
	}
	v, err := l.client.ValidatePolicy(ctx, cp)
	if err != nil {
		return &engine.Refusal{Engine: Name, Capability: engine.GrantsACLs, Pointer: "/grants",
			Reason: "Tailscale didn't answer the empty-grants validation check: " + err.Error()}
	}
	if !v.Valid {
		return &engine.Refusal{Engine: Name, Capability: engine.GrantsACLs, Pointer: "/grants",
			Reason: "Tailscale didn't validate the empty-grants check copy (" + v.String() + ")"}
	}
	return nil
}

// BootstrapPolicy is the minimal deny-all policy the engine sets before
// nodes join: every plan, device and policy tag owned by [], and an empty
// acls list. OpenTofu then imports and overwrites it with the lowered
// policy plus the marker.
func BootstrapPolicy(plan engine.LabPlan, lowered []byte) ([]byte, error) {
	tags := map[string]bool{}
	for _, d := range plan.Devices {
		for _, t := range d.Tags {
			tags[t] = true
		}
		if d.User != "" {
			tags[TagForUser(d.User)] = true
		}
	}
	f, err := policy.Parse(lowered)
	if err != nil {
		return nil, err
	}
	for tag := range f.Policy.TagOwners {
		tags[tag] = true
	}
	for _, r := range f.References() {
		if r.Kind == policy.Tag {
			tags[r.Value] = true
		}
	}
	owners := map[string][]string{}
	names := make([]string, 0, len(tags))
	for tag := range tags {
		names = append(names, tag)
	}
	sort.Strings(names)
	for _, tag := range names {
		owners[tag] = []string{}
	}
	return json.Marshal(map[string]any{
		"tagOwners": owners,
		"acls":      []any{},
	})
}
