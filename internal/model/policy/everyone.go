package policy

import (
	"regexp"
	"slices"
	"strings"
)

// everyone is whether one side of a rule names every device: with *, or with
// autogroup:danger-all as a source. Another way to cover them all, such as an
// address range, isn't looked for (decisions 0050 and 0053).
type everyone int

// The zero value claims nothing. Only forms Tailscale's docs give are ever
// said not to be every device (decision 0063).
const (
	mayBeEveryone everyone = iota
	isEveryone
	notEveryone
)

// The names below are in a form the docs give for one side of a rule or both,
// and none is every device. They're from the policy file and "Targets and
// selectors" pages, checked 2026-12-29:
// https://tailscale.com/docs/reference/syntax/policy-file
// https://tailscale.com/docs/reference/targets-and-selectors
//
// The docs give autogroup:danger-all and autogroup:shared as sources only, and
// autogroup:internet and autogroup:self as destinations only.
// autogroup:members is the older name of autogroup:member, which "will
// continue to work". autogroup:nonroot is for SSH logins alone.
var (
	eitherSideAutogroups = []string{
		"autogroup:member", "autogroup:members", "autogroup:tagged", "autogroup:owner", "autogroup:admin",
		"autogroup:it-admin", "autogroup:network-admin", "autogroup:billing-admin", "autogroup:auditor",
	}
	sourceAutogroups      = append([]string{"autogroup:shared"}, eitherSideAutogroups...)
	destinationAutogroups = append([]string{"autogroup:internet", "autogroup:self"}, eitherSideAutogroups...)

	// svc:web-server is a Tailscale Service, and appc:example-app an app
	// connector (https://tailscale.com/docs/features/app-connectors/magicip-mode).
	destinationOnly = regexp.MustCompile(`^(svc|appc):[A-Za-z0-9][A-Za-z0-9._-]*$`)

	domainLogins = regexp.MustCompile(`^user:\*@[^@:*\s]+$`)
)

// DomainLogins says whether a name is every member in one domain, as the docs
// write it: user:*@example.com.
func DomainLogins(v string) bool { return domainLogins.MatchString(v) }

// everySource reads a rule's sources, which are nil when it gives none.
func (f *File) everySource(src []string) everyone {
	if slices.Contains(src, "autogroup:danger-all") {
		return isEveryone // "all devices, even those outside your tailnet"
	}
	return f.everyone(src, func(v string) bool { return slices.Contains(sourceAutogroups, v) })
}

// everyDestination reads a rule's destinations, without an ACL's ports. They're
// nil when it gives none.
func (f *File) everyDestination(dst []string) everyone {
	return f.everyone(dst, func(v string) bool {
		return slices.Contains(destinationAutogroups, v) || destinationOnly.MatchString(v)
	})
}

// everyone reads one side of a rule. Any entry the docs give no form for may
// be every device: headscale 0.29.6 reads " *" as *. oneSide says whether a
// name is in one of the forms the docs give for that side alone.
func (f *File) everyone(entries []string, oneSide func(string) bool) everyone {
	if slices.Contains(entries, "*") {
		return isEveryone
	}
	if entries == nil || slices.ContainsFunc(entries, func(v string) bool { return !f.documented(v) && !oneSide(v) }) {
		return mayBeEveryone
	}
	return notEveryone
}

// documented says whether a name is in a form the docs give for both sides of
// a rule, and so can't be every device. It doesn't say whom it names: a tag or
// a login spelled oddly is still one, and suite.Resolver reads it.
func (f *File) documented(v string) bool {
	if strings.Contains(v, "*") {
		return DomainLogins(v)
	}
	// The docs write a host both ways: example-host-1 and host:example-host-1.
	if name, ok := strings.CutPrefix(v, "host:"); ok && KindOf(name, f.Policy.Hosts) == Host {
		v = name
	}
	switch KindOf(v, f.Policy.Hosts) {
	case Host:
		return v == strings.TrimSpace(v)
	case Autogroup, Other:
		return false // only the names listed above
	}
	return true
}

// either is a rule's field or its older spelling, src or users, and nil when
// the rule has neither. An empty list is nobody, which isn't the same.
func either(list, older []string) []string {
	if list == nil && older == nil {
		return nil
	}
	return append(append([]string{}, list...), older...)
}

// hostsOf are an ACL's destinations without their ports.
func hostsOf(dst []string) []string {
	if dst == nil {
		return nil
	}
	out := make([]string, len(dst))
	for i, d := range dst {
		out[i], _ = CutPorts(d)
	}
	return out
}
