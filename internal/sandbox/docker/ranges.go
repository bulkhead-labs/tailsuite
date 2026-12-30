package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// errPodmanLAN is why a lab on Podman has no LANs: it would put the host on a
// network with a real network's addresses (0042, 0068).
var errPodmanLAN = errors.New("LANs behind subnet routers need Docker: Podman always gives this computer an address in a network's range")

// A Clash is one reason why this computer can't hold a LAN with its real range.
type Clash struct {
	LAN    string // its name, or "" where only its range is known
	Reason string // what has the range, and what to do about it
}

func (c Clash) String() string {
	if c.LAN == "" {
		return c.Reason
	}
	return "lan " + c.LAN + ": " + c.Reason
}

// RangeError says what has the ranges of a lab's LANs, and how to free them.
type RangeError struct {
	Clashes []Clash
	// Before says that nothing had been created yet.
	Before bool
}

func (e *RangeError) Error() string {
	lines := make([]string, len(e.Clashes))
	for i, c := range e.Clashes {
		lines[i] = c.String()
	}
	msg := strings.Join(lines, "\n")
	if e.Before {
		msg += " Nothing was created."
	}
	return msg
}

// Clashes finds every reason why this computer can't hold these LANs. networks
// are all of Docker's, and own is what HostAddrs gives. A computer that's
// merely on a network with a LAN's range is no clash: Docker gives it no
// address or route on the lab's side, so each side keeps to its own (0068).
func Clashes(networks []network.Summary, own []netip.Addr, lans []model.LAN) []Clash {
	var out []Clash
	for _, l := range lans {
		// A lab builds no IPv6 LAN (0066).
		if !l.Range.Addr().Is4() {
			continue
		}
		for _, n := range networks {
			if theirs, ok := overlap(n, l.Range); ok {
				out = append(out, Clash{LAN: l.Name, Reason: has(n, theirs, l.Range)})
			}
		}
		// Asked on the lab's bridge who has one of its own addresses, the host
		// may answer, and win against the machine.
		for _, m := range l.Machines {
			for _, a := range own {
				if a == m.IP {
					out = append(out, Clash{LAN: l.Name, Reason: fmt.Sprintf("this computer's own address is %s, which is %s's. Run tailsuite on another computer, such as in CI, or take %s out of lab.yaml.", a, m.Name, m.Name)})
				}
			}
		}
	}
	return out
}

// overlap finds a range of a Docker network that Docker won't hold r beside.
// Docker keeps the ranges of the whole swarm, and those that another IPAM
// driver gives out, apart from the ones it checks. A config-only network is a
// template, and holds nothing.
func overlap(n network.Summary, r netip.Prefix) (netip.Prefix, bool) {
	if n.ConfigOnly || n.Scope == "swarm" || n.Scope == "global" || n.IPAM.Driver != "" && n.IPAM.Driver != "default" {
		return netip.Prefix{}, false
	}
	for _, c := range n.IPAM.Config {
		if c.Subnet.IsValid() && c.Subnet.Overlaps(r) {
			return c.Subnet, true
		}
	}
	return netip.Prefix{}, false
}

// has says that a Docker network has theirs, so not r, and what to do.
func has(n network.Summary, theirs, r netip.Prefix) string {
	if run := n.Labels[sandbox.LabelRun]; run != "" {
		return fmt.Sprintf("another tailsuite lab (run %s) has %s. Take it down first, with tailsuite down --run %s, and run this again.", run, theirs, run)
	}
	msg := fmt.Sprintf("Docker's network %q already has %s, and Docker can't hold %s beside it. ", n.Name, theirs, r)
	if n.Name == "bridge" {
		return msg + `That one is Docker's own and can't be removed. Give it another range ("bip" in Docker's settings), or run tailsuite on another computer, such as in CI.`
	}
	return msg + "Remove that network, or give it another range, and run this again."
}

// CheckRanges asks Docker and this computer whether a lab can have these LANs,
// before anything is created. A *RangeError says what has a range. Any other
// error means that it couldn't tell, which is never "no clash".
func CheckRanges(ctx context.Context, cli *client.Client, lans []model.LAN) error {
	if len(lans) == 0 {
		return nil
	}
	v, err := cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return fmt.Errorf("docker: checking the LANs' ranges: %w", err)
	}
	if isPodmanEngine(v) {
		return errPodmanLAN
	}
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return fmt.Errorf("docker: checking the LANs' ranges: listing Docker's networks: %w", err)
	}
	own, err := HostAddrs(ctx, cli)
	if err != nil {
		return err
	}
	if clashes := Clashes(networks.Items, own, lans); len(clashes) > 0 {
		return &RangeError{Clashes: clashes, Before: true}
	}
	return nil
}

// HostAddrs are this computer's own addresses, if Docker runs on it. They're
// for Clashes, and for choosing addresses that the host won't answer for.
// Where Docker runs on another computer, or in a virtual machine as on a Mac,
// there are none: this computer isn't on the lab's networks, and nothing can
// ask the one that is.
func HostAddrs(ctx context.Context, cli *client.Client) ([]netip.Addr, error) {
	info, err := cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker: asking which computer Docker runs on: %w", err)
	}
	host, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("docker: reading this computer's name: %w", err)
	}
	if info.Info.Name != host {
		return nil, nil
	}
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("docker: reading this computer's addresses: %w", err)
	}
	var out []netip.Addr
	for _, a := range list {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, fmt.Errorf("docker: reading this computer's addresses: %w", err)
		}
		out = append(out, p.Addr().Unmap())
	}
	return out, nil
}

// isOverlap says whether Docker refused a network because of another's range,
// in the words of its address manager or of its bridge driver.
func isOverlap(err error) bool {
	return strings.Contains(err.Error(), "Pool overlaps with other one") || strings.Contains(err.Error(), "networks have overlapping IPv4")
}

// rangeTaken is what CreateNetwork says when Docker refuses a range, such as
// one that a network took since CheckRanges. refused is Docker's error.
func rangeTaken(ctx context.Context, cli *client.Client, r netip.Prefix, refused error) error {
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return fmt.Errorf("another of Docker's networks has a part of %s (%w), and listing them to say which one failed: %w", r, refused, err)
	}
	if clashes := Clashes(networks.Items, nil, []model.LAN{{Range: r}}); len(clashes) > 0 {
		return &RangeError{Clashes: clashes}
	}
	return fmt.Errorf("another of Docker's networks has a part of %s (%w), and none that it lists now does; run this again", r, refused)
}
