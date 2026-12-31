package engine

import (
	"context"
	"net/netip"
	"slices"
)

// InternetLab is a Lab with a stand-in for the internet behind an exit node (0071).
// It's an interface of its own so that an engine that builds none has nothing to say.
// For the stand-in, Serves says whether the exit node's filter has its marker, and
// Forwards whether the exit node's kernel would pass traffic on to the stand-in and
// the lab's LANs, and nowhere else.
type InternetLab interface {
	Lab
	// Internet is the stand-in, and false when this lab has none. Its Name, which
	// its agent answers with, is model.Internet. Range is its network, inside one of
	// StandInRanges, Router the exit node, and RouterIP that one's address there. It
	// has no LAN, and Machines doesn't have it.
	Internet() (LANNode, bool)
	// ExitRouteOn reads the exit node's own network map, now. An error says that
	// 0.0.0.0/0 isn't in it, or that it couldn't be read.
	ExitRouteOn(ctx context.Context) error
	// UsesExit reads a device's own settings, now. An error says that it isn't told to
	// use the exit node, or that they couldn't be read. A device that is told to, and
	// has no route there since the policy keeps the two apart, is no error.
	UsesExit(ctx context.Context, n Node) error
}

// standInRanges are reserved for documentation (RFC 5737), so nobody on the real
// internet has an address there. The third such range is the readiness markers'.
var standInRanges = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}

// StandInRanges are the only ranges that the stand-in's network may be in.
func StandInRanges() []netip.Prefix { return slices.Clone(standInRanges) }
