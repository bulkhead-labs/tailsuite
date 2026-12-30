package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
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
	var msg string
	for i, c := range e.Clashes {
		switch {
		case i == 0:
		case c.LAN == "":
			// One line, for the caller to put the LAN's name before.
			msg += " "
		default:
			msg += "\n"
		}
		msg += c.String()
	}
	if e.Before {
		msg += " Nothing was created."
	}
	return msg
}

// Clashes finds every reason why this computer can't hold these LANs. networks
// are all of Docker's, and own is what HostAddrs gives: where it isn't known,
// a machine's own address isn't checked. A computer that's merely on a network
// with a LAN's range is no clash: Docker gives it no address or route on the
// lab's side, so each side keeps to its own (0068).
func Clashes(networks []network.Summary, own sandbox.HostAddrs, lans []model.LAN) []Clash {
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
			for _, a := range own.Addrs {
				if own.Known && a == m.IP {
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
//
// Without an error, the addresses say whether everything was checked. Where
// they aren't known, nobody could ask whether Docker's computer has a machine's
// own address, so a ping to a machine proves nothing (0068). They're for
// engine.PlanLANs too. Without LANs nothing is asked, and nothing known.
func CheckRanges(ctx context.Context, cli *client.Client, lans []model.LAN) (sandbox.HostAddrs, error) {
	if len(lans) == 0 {
		return sandbox.HostAddrs{}, nil
	}
	v, err := cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: checking the LANs' ranges: %w", err)
	}
	if isPodmanEngine(v) {
		return sandbox.HostAddrs{}, errPodmanLAN
	}
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: checking the LANs' ranges: listing Docker's networks: %w", err)
	}
	own, err := HostAddrs(ctx, cli)
	if err != nil {
		return sandbox.HostAddrs{}, err
	}
	if clashes := Clashes(networks.Items, own, lans); len(clashes) > 0 {
		return own, &RangeError{Clashes: clashes, Before: true}
	}
	return own, nil
}

// HostAddrs are the addresses of the computer that Docker runs on, if that's
// this one. If it's another one, a virtual machine as on a Mac, or the one
// around tailsuite's own container, nothing here can ask it, and the answer says
// so. They change, so a later command on the same lab has to ask again.
//
// The name that Docker gives for its computer decides. So another computer with
// this one's name is taken for this one.
func HostAddrs(ctx context.Context, cli *client.Client) (sandbox.HostAddrs, error) {
	info, err := cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: asking which computer Docker runs on: %w", err)
	}
	host, err := os.Hostname()
	if err != nil {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: reading this computer's name: %w", err)
	}
	name := info.Info.Name
	if name == "" || host == "" {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: can't tell whether Docker runs on this computer: Docker's is called %q, and this one %q", name, host)
	}
	if name != host {
		return sandbox.HostAddrs{Why: fmt.Sprintf("Docker's computer is called %q and this one %q, so it's another one, a virtual machine, or the one that tailsuite's own container runs on. tailsuite can't ask it which addresses it has", name, host)}, nil
	}
	// Its networks are in a network namespace of its own, under this
	// computer's name.
	if slices.Contains(info.Info.SecurityOptions, "name=rootless") {
		return sandbox.HostAddrs{Why: "Docker runs without root, in a network of its own, and tailsuite can't ask which addresses are in there"}, nil
	}
	list, err := net.InterfaceAddrs()
	if err != nil {
		return sandbox.HostAddrs{}, fmt.Errorf("docker: reading this computer's addresses: %w", err)
	}
	return ownAddrs(list)
}

// ownAddrs reads a computer's list of its addresses. Every computer has one, if
// only the loopback one, so an empty list is no answer.
func ownAddrs(list []net.Addr) (sandbox.HostAddrs, error) {
	if len(list) == 0 {
		return sandbox.HostAddrs{}, errors.New("docker: reading this computer's addresses: it gave none, not even its loopback one")
	}
	own := sandbox.HostAddrs{Known: true}
	for _, a := range list {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return sandbox.HostAddrs{}, fmt.Errorf("docker: reading this computer's addresses: %w", err)
		}
		own.Addrs = append(own.Addrs, p.Addr().Unmap())
	}
	return own, nil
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
	if clashes := Clashes(networks.Items, sandbox.HostAddrs{}, []model.LAN{{Range: r}}); len(clashes) > 0 {
		return &RangeError{Clashes: clashes}
	}
	return fmt.Errorf("another of Docker's networks has a part of %s (%w), and none that it lists now does; run this again", r, refused)
}
