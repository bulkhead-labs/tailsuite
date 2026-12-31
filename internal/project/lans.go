package project

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/model"
)

// LabLAN is a network behind a subnet router, in lab.yaml (0066).
type LabLAN struct {
	// Range is the network's addresses, such as 10.20.0.0/24.
	Range string `yaml:"range"`
	// Router is the device between the network and the tailnet. It has to
	// advertise a route to each host.
	Router string `yaml:"router"`
	// Hosts are the network's machines, by name. They run no Tailscale.
	Hosts map[string]LabHost `yaml:"hosts"`
}

// LabHost is one machine on a LAN.
type LabHost struct {
	// IP is its address, in the LAN's range.
	IP string `yaml:"ip"`
	// Listen is what listens on it, as on a device.
	Listen []Listen `yaml:"listen"`
}

// Listeners is what lab.yaml says listens on a device, its SSH server included,
// or on a machine behind one, which has no such server. The two share one set of
// names.
func (lab Lab) Listeners(name string) []Listen {
	if d, ok := lab.Devices[name]; ok {
		return d.Listeners()
	}
	_, h, _ := lab.host(name)
	return h.Listen
}

// ListenField is where Listeners(name) are written in lab.yaml, for a message
// that says to add one.
func (lab Lab) ListenField(name string) string {
	if lan, _, ok := lab.host(name); ok {
		return "lans." + lan + ".hosts." + name
	}
	return "devices." + name
}

// ExitNodes are the devices that lab.yaml says are exit nodes, sorted.
func (lab Lab) ExitNodes() []string {
	return slices.DeleteFunc(sortedKeys(lab.Devices), func(name string) bool { return !lab.Devices[name].ExitNode })
}

// Beyond says whether the project has paths that end beyond a device: at a machine
// on a LAN, or on the internet behind an exit node (0066, 0071).
func (lab Lab) Beyond() bool {
	return len(lab.LANs) > 0 || len(lab.ExitNodes()) > 0
}

func (lab Lab) host(name string) (lan string, h LabHost, ok bool) {
	for _, lan := range sortedKeys(lab.LANs) {
		if h, ok := lab.LANs[lan].Hosts[name]; ok {
			return lan, h, true
		}
	}
	return "", LabHost{}, false
}

// MarkerAddress is the source of the engines' readiness marker, the rule that
// shows a policy has arrived. ControlName is the lab's own control server. No
// project can use either. (Both are the engines' constants, as a test checks:
// this package can't import them.)
const (
	MarkerAddress = "192.0.2.77"
	ControlName   = "tailsuite-headscale"
)

// notRoutable are the addresses that the lab can't build a route to, each as the
// end of a sentence about them. It's about the lab alone: production may have a
// route to some of them. A 4via6 range is among the devices' own IPv6 addresses,
// so it comes first.
var notRoutable = []struct {
	addrs netip.Prefix
	are   string
}{
	{via6, "Tailscale's 4via6 addresses, each of which stands for an IPv4 one behind a router"},
	{netip.MustParsePrefix("100.64.0.0/10"), "the addresses Tailscale gives devices, and the lab's own devices have theirs there"},
	{netip.MustParsePrefix("fd7a:115c:a1e0::/48"), "the addresses Tailscale gives devices, and the lab's own devices have theirs there"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback addresses, which never leave a computer"},
	{netip.MustParsePrefix("::1/128"), "loopback addresses, which never leave a computer"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local addresses, which no router forwards"},
	{netip.MustParsePrefix("fe80::/10"), "link-local addresses, which no router forwards"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast addresses, which no machine has as its own"},
	{netip.MustParsePrefix("ff00::/8"), "multicast addresses, which no machine has as its own"},
	{netip.MustParsePrefix(MarkerAddress + "/32"), "the address tailsuite uses to see that a policy has arrived"},
}

// via6 is what every 4via6 route is in
// (https://tailscale.com/docs/features/subnet-routers/4via6-subnets, read
// 2026-12-30).
var via6 = netip.MustParsePrefix("fd7a:115c:a1e0:b1a::/64")

// readRange reads an address range as Tailscale wants a route: written from its
// first address. problem is the rest of a sentence about it, and p is then the
// range that was probably meant, or the zero value.
func readRange(s string) (p netip.Prefix, problem string) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil || p.Addr().Is4In6():
		return netip.Prefix{}, fmt.Sprintf("%q isn't written as a route is, such as 10.20.0.0/24", s)
	case p != p.Masked():
		return p.Masked(), fmt.Sprintf("%s isn't the first address of its range; write %s", s, p.Masked())
	}
	return p, ""
}

// noRouteThere says why the lab can't have a range behind a router, or "".
func noRouteThere(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	for _, n := range notRoutable {
		switch {
		case !p.Overlaps(n.addrs):
		case p.Bits() >= n.addrs.Bits():
			return fmt.Sprintf("%s is among %s", p, n.are)
		default:
			return fmt.Sprintf("%s has %s in it, %s", p, n.addrs, n.are)
		}
	}
	return ""
}

// checkRoutes checks the routes a device advertises.
func checkRoutes(bad func(string, ...any), device string, routes []string) {
	seen := map[netip.Prefix]bool{}
	for _, r := range routes {
		// What the lab can't build comes before how it's written, so that no
		// fix leads to another problem.
		p, problem := readRange(r)
		switch {
		case p.IsValid() && p.Bits() == 0:
			bad("device %s: route %s makes it an exit node; write `exit_node: true` in its place", device, p)
		case noRouteThere(p) != "":
			bad("device %s: route %s. The lab can't build a route there; leave it out of lab.yaml", device, noRouteThere(p))
		case problem != "":
			bad("device %s: route %s", device, problem)
			continue
		case seen[p]:
			bad("device %s: route %s twice; keep one", device, p)
		}
		seen[p] = true
	}
}

// checkExitNodes keeps the name that a test gives the internet for the internet,
// in a project where something leads there (0071).
func (lab Lab) checkExitNodes(bad func(string, ...any)) {
	for _, name := range sortedKeys(lab.Devices) {
		if !lab.Devices[name].ExitNode {
			continue
		}
		what := "a device"
		lan, _, isHost := lab.host(model.Internet)
		if isHost {
			what = "a host on the LAN " + lan
		}
		if _, isDevice := lab.Devices[model.Internet]; isDevice || isHost {
			bad("%s is %s, and with the exit node %s it's what a test calls the internet; rename it", model.Internet, what, name)
		}
		return // once, whatever the number of exit nodes
	}
}

// checkLANs checks each LAN, and them all together.
func (lab Lab) checkLANs(bad func(string, ...any)) {
	ranges := map[string]netip.Prefix{} // the ones that can be read
	names := map[string]string{}        // what else has a name, as the end of "printer is both …"
	for name := range lab.Devices {
		names[name] = "a device"
	}
	for _, name := range sortedKeys(lab.LANs) {
		lan := lab.LANs[name]
		on := "lan " + name
		if !dnsLabel.MatchString(name) {
			on = fmt.Sprintf("lan %q", name)
			bad("%s: a name is lower-case letters, digits and hyphens", on)
		}
		r, problem := readRange(lan.Range)
		if lan.Range == "" {
			problem = "it has no range:, such as 10.20.0.0/24"
		}
		if there := noRouteThere(r); there != "" {
			problem = there + ". The lab can't build a LAN there; leave it out of lab.yaml"
		}
		if problem != "" {
			bad("%s: %s", on, problem)
		} else {
			ranges[name] = r
			if n := room(r); float64(len(lan.Hosts)+2) > n {
				bad("%s: %s has room for %.0f machines, and the lab needs one for each host and 2 for itself", on, r, n)
			}
		}
		router, isDevice := lab.Devices[lan.Router]
		switch {
		case lan.Router == "":
			bad("%s: it has no router:, the device between it and the tailnet", on)
		case !isDevice:
			bad("%s: router %s isn't a device; add it under devices:", on, lan.Router)
		}
		at := map[netip.Addr]string{}
		for _, host := range sortedKeys(lan.Hosts) {
			h := lan.Hosts[host]
			switch other := names[host]; {
			case !dnsLabel.MatchString(host):
				bad("%s: host %q: a name is lower-case letters, digits and hyphens", on, host)
			case host == ControlName:
				bad("%s: host %s has the name of the lab's own control server; rename it", on, host)
			case other == "a device":
				bad("%s is both a device and a host on the LAN %s; rename one", host, name)
			case other != "":
				bad("%s is a host on both the LANs %s and %s; rename one", host, other, name)
			default:
				names[host] = name
			}
			checkListeners(bad, on+": host "+host, h.Listen)
			a, err := netip.ParseAddr(h.IP)
			switch {
			case h.IP == "":
				bad("%s: host %s has no ip:, its address on the LAN", on, host)
				continue
			case err != nil || a.Zone() != "":
				bad("%s: host %s: ip %q; want its address on the LAN, such as 10.20.0.15", on, host, h.IP)
				continue
			case problem != "":
				continue // nothing to compare it with
			case !r.Contains(a):
				bad("%s: host %s has %s, which isn't in %s", on, host, a, r)
				continue
			case a == r.Addr() || a.Is4() && a == lastAddr(r):
				if room(r) > 0 {
					bad("%s: host %s has %s, which is the network's own address or its broadcast address; give it another in %s", on, host, a, r)
				}
				continue
			case at[a] != "":
				bad("%s: hosts %s and %s both have %s; give one another address", on, at[a], host, a)
			}
			at[a] = host
			if isDevice && !leads(router.Routes, a) {
				bad("%s: %s advertises no route to %s (%s); add %s to devices.%s.routes", on, lan.Router, host, a, r, lan.Router)
			}
		}
	}
	for i, a := range sortedKeys(ranges) {
		for _, b := range sortedKeys(ranges)[i+1:] {
			if ranges[a].Overlaps(ranges[b]) {
				bad("lans %s and %s overlap (%s, %s), and Docker can't hold both; keep one", a, b, ranges[a], ranges[b])
			}
		}
	}
}

// leads says whether one of a device's advertised routes holds an address.
func leads(routes []string, a netip.Addr) bool {
	return slices.ContainsFunc(routes, func(s string) bool {
		p, problem := readRange(s)
		return problem == "" && p.Contains(a)
	})
}

// room is how many addresses of a range a host can have: all but the first, and
// for IPv4 the last.
func room(p netip.Prefix) float64 {
	all := math.Exp2(float64(p.Addr().BitLen() - p.Bits()))
	if p.Addr().Is4() {
		return max(0, all-2)
	}
	return max(0, all-1)
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	for i := range a {
		for b := range 8 {
			if i*8+b >= p.Bits() {
				a[i] |= 0x80 >> b
			}
		}
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// checkEnabled checks the routes tofu/ turns on for a device. They're
// production's, so any range is right that Tailscale could route, exit routes
// and IPv6 included.
func checkEnabled(device string, routes []string) []error {
	var errs []error
	seen := map[netip.Prefix]bool{}
	for _, r := range routes {
		p, problem := readRange(r)
		if problem == "" && seen[p] {
			problem = r + " twice"
		}
		if problem != "" {
			errs = append(errs, fmt.Errorf("%s: device %s: route %s", TFVarsFile, device, problem))
			continue
		}
		seen[p] = true
	}
	return errs
}

// onlyEnabled are the routes tofu/ turns on that the lab's device doesn't
// advertise, as warnings: the lab has no such route. None says to take one out of
// tofu/, since that turns it off in production.
func onlyEnabled(devices []model.Device) []string {
	var out []string
	for _, d := range devices {
		for _, p := range d.Routes.Enabled {
			switch {
			case slices.Contains(d.Routes.Advertised, p):
			case p.Bits() == 0 && !d.ExitNode:
				out = append(out, fmt.Sprintf("%s turns on %s for %s, which makes it an exit node, and lab.yaml doesn't say that it is one: if %s does advertise it, write `exit_node: true` under devices.%s", TFVarsFile, p, d.Name, d.Name, d.Name))
			case p.Bits() == 0 && !d.ExitNodeOn():
				out = append(out, fmt.Sprintf("%s turns on %s for %s and not %s, so it isn't on as an exit node: list both", TFVarsFile, p, d.Name, model.ExitRoute))
			case p.Bits() == 0:
			case noRouteThere(p) != "":
				out = append(out, fmt.Sprintf("%s turns on %s for %s, and the lab can't build a route there, so nothing here tests it: %s", TFVarsFile, p, d.Name, noRouteThere(p)))
			default:
				out = append(out, fmt.Sprintf("%s turns on %s for %s, and lab.yaml doesn't say that it advertises exactly that range, so the lab has no such route: if %s does advertise it, add it to devices.%s.routes", TFVarsFile, p, d.Name, d.Name, d.Name))
			}
		}
	}
	return out
}

// ranges reads address ranges that have been checked, sorted.
func ranges(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, problem := readRange(s); problem == "" {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	return out
}

// buildLANs are lab.yaml's LANs in the model, sorted, as are their machines.
func buildLANs(lab Lab) []model.LAN {
	var out []model.LAN
	for _, name := range sortedKeys(lab.LANs) {
		l := lab.LANs[name]
		lan := model.LAN{Name: name, Range: ranges([]string{l.Range})[0], Router: l.Router, Machines: []model.Machine{}, Origin: model.Declared}
		for _, host := range sortedKeys(l.Hosts) {
			lan.Machines = append(lan.Machines, model.Machine{Name: host, IP: netip.MustParseAddr(l.Hosts[host].IP)})
		}
		out = append(out, lan)
	}
	return out
}

// routeStrings is ranges the other way round, for a values file.
func routeStrings(routes []netip.Prefix) []string {
	var out []string
	for _, p := range routes {
		out = append(out, p.String())
	}
	return out
}
