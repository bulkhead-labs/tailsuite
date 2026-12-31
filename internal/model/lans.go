package model

import (
	"net/netip"
	"slices"
)

// Routes are the address ranges behind a device, a subnet router. A route
// leads somewhere only when it's on, which takes both sides (decision 0066).
type Routes struct {
	// Advertised are the ranges the device itself offers a way to.
	Advertised []netip.Prefix `json:"advertised,omitempty"`
	// Enabled are the ranges tofu/ turns on for the device.
	Enabled []netip.Prefix `json:"enabled,omitempty"`
}

// On are the routes that are on: advertised, and enabled as exactly the same
// range. A wider or a narrower one that's enabled turns nothing on.
func (r Routes) On() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range r.Advertised {
		if slices.Contains(r.Enabled, p) {
			out = append(out, p)
		}
	}
	return out
}

// Internet is what a test calls whatever is behind an exit node, and where a
// path there ends.
const Internet = "internet"

// ExitRoute is the route that turns an exit node on (decision 0071).
var ExitRoute = netip.MustParsePrefix("0.0.0.0/0")

// ExitNodeOn says whether the device is an exit node that's on: lab.yaml says it
// is one, and tofu/ lists 0.0.0.0/0 for it.
func (d Device) ExitNodeOn() bool {
	return d.ExitNode && slices.Contains(d.Routes.Enabled, ExitRoute)
}

// LAN is a network behind a subnet router. It isn't part of the tailnet: it's
// what a route of the tailnet leads to, and no command exports or deploys it.
type LAN struct {
	Name  string       `json:"name"`
	Range netip.Prefix `json:"range"`
	// Router is the device between the LAN and the tailnet.
	Router string `json:"router"`
	// Machines are the LAN's own, sorted by name. They run no Tailscale, so
	// they have no user and no tags.
	Machines []Machine `json:"machines"`

	Origin Origin `json:"origin"`
}

// Machine is one machine on a LAN.
type Machine struct {
	// Name is unique among the machines and the devices.
	Name string `json:"name"`
	// IP is its address on the LAN.
	IP netip.Addr `json:"ip"`
}

// Machine returns the machine with a name, and the LAN it's on.
func (t *Tailnet) Machine(name string) (Machine, LAN, bool) {
	for _, l := range t.LANs {
		for _, m := range l.Machines {
			if m.Name == name {
				return m, l, true
			}
		}
	}
	return Machine{}, LAN{}, false
}

// RouteTo is a device's route.
type RouteTo struct {
	Device string
	Route  netip.Prefix
}

// RoutesTo are the routes that hold an address, the narrowest first: those that
// are on, or with advertised, whether they are or not.
func (t *Tailnet) RoutesTo(a netip.Addr, advertised bool) []RouteTo {
	var out []RouteTo
	for _, d := range t.Devices {
		routes := d.Routes.On()
		if advertised {
			routes = d.Routes.Advertised
		}
		for _, p := range routes {
			if p.Contains(a) {
				out = append(out, RouteTo{Device: d.Name, Route: p})
			}
		}
	}
	slices.SortStableFunc(out, func(x, y RouteTo) int { return y.Route.Bits() - x.Route.Bits() })
	return out
}
