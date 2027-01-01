package docker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// errPodmanLAN is why a lab on Podman has no LANs, and no stand-in for the internet. On its bridges the host has an
// address of the range (0042). And a macvlan network without a parent, which
// Docker keeps to itself, is put on the host's own network card.
var errPodmanLAN = errors.New("LANs behind subnet routers and the lab's stand-in for the internet need Docker: Podman can't make a network that this computer isn't on")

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
// are all of Docker's. What the computer itself has is no clash, an address or
// a route in the range or a machine's very own address: it isn't on the lab's
// side, so each side keeps to its own (0068).
func Clashes(networks []network.Summary, lans []model.LAN) []Clash {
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
	}
	return out
}

// overlap finds a range of a Docker network that Docker won't hold r beside.
func overlap(n network.Summary, r netip.Prefix) (netip.Prefix, bool) {
	for _, theirs := range held(n) {
		if theirs.Overlaps(r) {
			return theirs, true
		}
	}
	return netip.Prefix{}, false
}

// held are a network's ranges, if Docker won't hold another beside them. It keeps
// those of the whole swarm, and those that another IPAM driver gives out, apart from
// the ones it checks. A config-only network is a template, and holds nothing.
func held(n network.Summary) (out []netip.Prefix) {
	if n.ConfigOnly || n.Scope == "swarm" || n.Scope == "global" || n.IPAM.Driver != "" && n.IPAM.Driver != "default" {
		return nil
	}
	for _, c := range n.IPAM.Config {
		if c.Subnet.IsValid() {
			out = append(out, c.Subnet)
		}
	}
	return out
}

// Ranges are the ranges that this computer's Docker networks have, for a lab to
// choose one of its own beside them (engine.PlanStandIn). An error means that it
// couldn't tell, which is never "none".
func Ranges(ctx context.Context, cli *client.Client) ([]netip.Prefix, error) {
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker: listing the ranges of its networks: %w", err)
	}
	var out []netip.Prefix
	for _, n := range networks.Items {
		out = append(out, held(n)...)
	}
	return out, nil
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

// CheckRanges asks Docker whether a lab can have these LANs, before anything is
// created. A *RangeError says what has a range. Any other error means that it
// couldn't tell, which is never "no clash". Without LANs nothing is asked.
func CheckRanges(ctx context.Context, cli *client.Client, lans []model.LAN) error {
	if len(lans) == 0 {
		return nil
	}
	v, err := cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return fmt.Errorf("docker: checking the ranges of the lab's networks: %w", err)
	}
	if isPodmanEngine(v) {
		return errPodmanLAN
	}
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return fmt.Errorf("docker: checking the ranges of the lab's networks: listing Docker's networks: %w", err)
	}
	if clashes := Clashes(networks.Items, lans); len(clashes) > 0 {
		return &RangeError{Clashes: clashes, Before: true}
	}
	return nil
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
	if clashes := Clashes(networks.Items, []model.LAN{{Range: r}}); len(clashes) > 0 {
		return &RangeError{Clashes: clashes}
	}
	return fmt.Errorf("another of Docker's networks has a part of %s (%w), and none that it lists now does; run this again", r, refused)
}
