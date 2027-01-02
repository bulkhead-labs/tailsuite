package suite

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// ApproverWarnings says what's wrong with the policy's autoApprovers, and then which
// routes they may turn on in production that tofu/ doesn't list (#44).
func (r *Resolver) ApproverWarnings() []string {
	return slices.Concat(r.brokenApprovers(), r.approvedUnlisted())
}

// brokenApprovers says which approvers of routes and exit nodes the policy leaves
// open, and which of the routes aren't ranges, each with its place in the file and
// the fix. Tailscale may reject the policy for one, and no test shows that: only
// tofu/ turns on a route (0069) or an exit node (0071) in the lab. A form that
// Tailscale's docs give is never warned of, even where lab.yaml doesn't say whom it
// names.
func (r *Resolver) brokenApprovers() []string {
	if r.t.Policy == nil {
		return nil
	}
	var out []string
	warn := func(at, format string, args ...any) {
		section := strings.Split(at, "/")[2]
		out = append(out, inPolicy(r.t.Policy, at)+": autoApprovers."+section+" has "+fmt.Sprintf(format, args...))
	}
	routes := r.t.Policy.Policy.AutoApprovers.Routes
	for _, route := range slices.Sorted(maps.Keys(routes)) {
		at := approversOf(route)
		if _, why := approvedRange(route); why != "" {
			warn(at, "%s, which %s", quoteOdd(route), why)
		}
		if routes[route] == nil {
			warn(at, "null for %s, where its approvers belong. Name them, or write [] for nobody", quoteOdd(route))
		}
		for i, id := range routes[route] {
			if why := r.unsettled(id); why != "" {
				warn(fmt.Sprintf("%s/%d", at, i), "%s for %s, and %s", quoteOdd(id), quoteOdd(route), why)
			}
		}
	}
	if r.t.Policy.IsNull("/autoApprovers/exitNode") {
		warn("/autoApprovers/exitNode", "null, where its approvers belong. Name them, or write [] for nobody")
	}
	for i, id := range r.t.Policy.Policy.AutoApprovers.ExitNode {
		if why := r.unsettled(id); why != "" {
			warn(fmt.Sprintf("/autoApprovers/exitNode/%d", i), "%s, and %s", quoteOdd(id), why)
		}
	}
	return out
}

// approversOf is the JSON pointer of a range's approvers.
func approversOf(route string) string {
	return "/autoApprovers/routes/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(route)
}

// exitRoutes are the two routes that an exit node advertises (0071).
var exitRoutes = []netip.Prefix{model.ExitRoute, netip.MustParsePrefix("::/0")}

// approvedUnlisted says which routes that lab.yaml advertises may be on in production
// though tofu/ doesn't list them, since an approver names their device, or since
// nobody can tell whether one does. It never says that a route is on: Tailscale's
// docs have an approver act when a route is first advertised, and not on one that
// waits already. It changes no result: a route is on in the lab when tofu/ lists it,
// and only then (0066).
func (r *Resolver) approvedUnlisted() []string {
	if r.t.Policy == nil {
		return nil
	}
	var out []string
	for _, d := range r.t.Devices {
		for _, route := range d.Routes.Advertised {
			if slices.Contains(d.Routes.Enabled, route) {
				continue
			}
			in, by := r.approves(d, route)
			u := unlisted{device: d.Name, routes: []netip.Prefix{route}, turnOn: fmt.Sprintf("%s's %s", d.Name, route)}
			switch in.Naming {
			case Names:
				id := r.t.Policy.Policy.AutoApprovers.Routes[by.routes][by.i]
				out = append(out, u.approved(inPolicy(r.t.Policy, fmt.Sprintf("%s/%d", approversOf(by.routes), by.i)),
					fmt.Sprintf("routes has %s for %s", quoteOdd(id), by.routes)))
			case MayName:
				out = append(out, u.unclear(in.why))
			}
		}
		if d.ExitNode {
			out = append(out, r.unlistedExit(d)...)
		}
	}
	return out
}

// unlistedExit is approvedUnlisted for an exit node, whose approvers have a list of
// their own. Tailscale's docs don't say whether an approver of the route 0.0.0.0/0
// approves one too.
func (r *Resolver) unlistedExit(d model.Device) []string {
	u := unlisted{device: d.Name, turnOn: d.Name + " as an exit node"}
	for _, route := range exitRoutes {
		if !slices.Contains(d.Routes.Enabled, route) {
			u.routes = append(u.routes, route)
		}
	}
	if len(u.routes) == 0 {
		return nil
	}
	if len(u.routes) < len(exitRoutes) { // it's an exit node already, for the other one
		u.half, u.turnOn = true, fmt.Sprintf("%s's %s", d.Name, u.routes[0])
	}
	switch who, why := r.ApprovesExit(d); who {
	case Names:
		for i, id := range r.t.Policy.Policy.AutoApprovers.ExitNode {
			if r.approver(id, d).Naming == Names {
				return []string{u.approved(inPolicy(r.t.Policy, fmt.Sprintf("/autoApprovers/exitNode/%d", i)), "exitNode has "+quoteOdd(id))}
			}
		}
	case MayName:
		return []string{u.unclear(why)}
	}
	for _, route := range u.routes {
		switch in, by := r.approves(d, route); in.Naming {
		case Names:
			id := r.t.Policy.Policy.AutoApprovers.Routes[by.routes][by.i]
			return []string{u.unclear(fmt.Sprintf("autoApprovers.routes has %s for %s, and Tailscale's docs don't say whether that approves an exit node", quoteOdd(id), by.routes))}
		case MayName:
			return []string{u.unclear("in autoApprovers.routes, " + in.why)}
		}
	}
	return nil
}

// unlisted is a route, or an exit node's one or two, that lab.yaml advertises and
// tofu/ doesn't list.
type unlisted struct {
	device string
	routes []netip.Prefix
	turnOn string // what Tailscale would turn on
	half   bool   // tofu/ lists the other of an exit node's two
}

// approved is the warning when an approver names the device. There may be others that
// do, for this range or a wider one, so it never says that changing this one is enough.
func (u unlisted) approved(line, has string) string {
	say := fmt.Sprintf("%s: autoApprovers.%s, so Tailscale may turn on %s without anyone approving it, and %s. %s",
		line, has, u.turnOn, u.notListed(), u.fix())
	if u.half { // tofu/ turns the other one on, whatever the approvers say
		return say
	}
	return say + fmt.Sprintf(". If not, change autoApprovers so that nothing there approves it for %s, and check in production that it's off: that change alone may not turn it off", u.device)
}

// unclear is the warning when nobody can tell whether an approver does.
func (u unlisted) unclear(why string) string {
	return fmt.Sprintf("%s, and tailsuite can't tell whether the policy's autoApprovers let Tailscale turn on %s without anyone approving it. %s. Why it can't tell: %s",
		u.notListed(), u.turnOn, u.fix(), why)
}

func (u unlisted) notListed() string {
	return fmt.Sprintf("%s doesn't list %s for %s", project.TFVarsFile, u.join(" or ", "%s"), u.device)
}

// fix is what to do when the route should be on. The module sets a device's whole
// list once it has one, and leaves a device without one alone.
func (u unlisted) fix() string {
	return fmt.Sprintf("tailsuite goes by that list, not by approvers. If it should be on in production, add %s to %s's routes there, with every other route it should keep: once a device has a list, OpenTofu's next apply turns off what isn't in it",
		u.join(" and ", "%q"), u.device)
}

func (u unlisted) join(and, format string) string {
	var out []string
	for _, p := range u.routes {
		out = append(out, fmt.Sprintf(format, p))
	}
	return strings.Join(out, and)
}

// unsettled is why the policy doesn't settle what an approver is, or "". It's about
// the policy alone: which of the lab's devices the approver names is approver's to
// say.
func (r *Resolver) unsettled(id string) string {
	pol := r.t.Policy.Policy
	in := reading{}
	switch policy.KindOf(id, pol.Hosts) {
	case policy.User:
		if policy.OneWayLogin(id) || policy.DomainLogins(id) {
			return ""
		}
	case policy.Group:
		if members, ok := pol.Groups[id]; members != nil || !ok && policy.SyncedGroup(id) {
			return ""
		}
	case policy.Autogroup:
		if policy.PeopleOrDevices(id) {
			return ""
		}
	case policy.Tag:
		if !policy.PlainTag(id) {
			break
		}
		if _, ok := pol.TagOwners[id]; ok {
			return ""
		}
		other, alike := findLookalikes(pol.TagOwners).of(id)
		switch {
		case alike:
			in = tagCase(other)
		case r.misread("tagOwners"):
			in = cantTell("the policy's tagOwners section has a key written twice, or one tailsuite doesn't know")
		default:
			return "tagOwners doesn't define that tag, so no device can have it. Define it there, or fix its spelling"
		}
	}
	if in.why == "" {
		in = r.approver(id, model.Device{})
	}
	return "tailsuite can't tell whom that names: " + in.why
}

// inPolicy names a place in the policy file, by its line.
func inPolicy(f *policy.File, canonical string) string {
	if at, ok := f.FilePointer(canonical); ok {
		if start, _, ok := f.Span(at); ok {
			return fmt.Sprintf("%s, line %d", project.PolicyFile, 1+bytes.Count(f.Raw[:start], []byte("\n")))
		}
	}
	return project.PolicyFile
}
