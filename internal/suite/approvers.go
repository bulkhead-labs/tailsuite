package suite

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// ApproverWarnings says which approvers of routes and exit nodes the policy leaves
// open, and which of the routes aren't ranges, each with its place in the file and
// the fix. Tailscale may reject the policy for one, and no test shows that: only
// tofu/ turns on a route (0069) or an exit node (0071) in the lab. A form that
// Tailscale's docs give is never warned of, even where lab.yaml doesn't say whom it
// names.
func (r *Resolver) ApproverWarnings() []string {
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
		at := "/autoApprovers/routes/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(route)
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
