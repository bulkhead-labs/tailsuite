package headscale

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// sshLeftOut says why headscale's copy leaves out an ssh rule, and the
// capability it's for, or "" when the copy can hold it. headscale rejects a
// whole policy for one ssh rule it doesn't take, and an ssh rule that doesn't
// refuse the run must never cost a result that isn't a login. So the copy holds
// only what headscale 0.29.6 takes, and the logins the other rules could be about
// are REFUSED (0065).
func (l *lowerer) sshLeftOut(base string, r policy.SSHRule) (c engine.Capability, why string) {
	// headscale reads these two from the file's bytes, where an escape such as
	// \t stays one.
	for _, field := range []string{"/action", "/checkPeriod"} {
		if start, end, ok := l.f.Span(l.ptr(base + field)); ok && l.has(base+field) && strings.Contains(string(l.f.Raw[start:end]), `\`) {
			return engine.SSH, "its " + field[1:] + " is written with an escape, which headscale can't read there"
		}
	}
	if action := strings.Trim(r.Action, " "); action != "accept" && action != "check" {
		return engine.SSH, "its action is " + strconv.Quote(r.Action) + ", and nobody has checked that Tailscale reads it as " + strings.TrimSpace(action)
	}
	if l.has(base+"/checkPeriod") && !l.f.IsNull(base+"/checkPeriod") {
		if strings.TrimSpace(r.Action) != "check" {
			return engine.SSHCheck, "it has a checkPeriod and its action is accept, and headscale takes one only with a check"
		}
		if _, err := time.ParseDuration(r.CheckPeriod); err != nil && r.CheckPeriod != "always" {
			return engine.SSHCheck, "headscale can't read its checkPeriod, " + strconv.Quote(r.CheckPeriod)
		}
	}
	tagged := false // some source is a tagged device, which reaches no user's
	for _, side := range []struct {
		field string
		names []string
	}{{"src", r.Src}, {"dst", r.Dst}} {
		if l.f.IsNull(base + "/" + side.field) {
			return engine.UnclearName, "its " + side.field + " is null, which Tailscale's docs give no meaning"
		}
		for _, v := range side.names {
			if c, why := l.sshName(v, side.field == "src"); why != "" {
				return c, why
			}
			if side.field == "src" {
				tagged = tagged || v == "autogroup:tagged" || strings.HasPrefix(v, "tag:")
				continue
			}
			switch {
			case tagged && (v == "autogroup:self" || v == "autogroup:member"):
				return engine.AutogroupMember, "it lets a tag into " + v + ", and headscale lets no tagged device into a user's"
			case v == "autogroup:member":
				// headscale takes it, as every member into every other's device (0072).
				return engine.AutogroupMember, "it names autogroup:member as a destination, and Tailscale's docs disagree on whether an ssh rule may. Write autogroup:self for each person's own devices, or a tag"
			case strings.Contains(v, "@") && !slices.Contains(r.Src, v):
				return engine.UnclearName, "its destination " + strconv.Quote(v) + " isn't written among its sources"
			}
		}
	}
	return "", ""
}

// sshName is sshLeftOut for one name in an ssh rule's src or dst.
func (l *lowerer) sshName(v string, src bool) (c engine.Capability, why string) {
	kind := policy.KindOf(v, l.p.Hosts)
	switch {
	case v == "autogroup:member" || v == "autogroup:tagged" || v == "autogroup:self" && !src:
		return "", ""
	case roleAutogroups[v] != "":
		if src {
			return "", "" // it becomes the users who hold the role
		}
		return engine.RoleAutogroups, "it names " + v + " as a destination, which headscale doesn't take in an ssh rule"
	case v == "autogroup:shared":
		return engine.AutogroupShared, "it names autogroup:shared, which headscale doesn't have"
	case kind == policy.IPSet:
		return engine.IPSets, "it names an IP set (" + v + "), which headscale has no section for"
	case kind == policy.Wildcard || kind == policy.Address || kind == policy.Host || v == "autogroup:danger-all":
		return engine.SSH, "it names " + v + ", which headscale doesn't take in an ssh rule"
	case kind == policy.User && l.model.OneLogin(v):
		return "", ""
	case kind == policy.Group && !src:
		return engine.SSH, "it names " + v + " as a destination, which headscale doesn't take in an ssh rule"
	case kind == policy.Group && policy.PlainGroup(v):
		if _, ok := l.p.Groups[v]; ok {
			return "", ""
		}
		return engine.UnclearName, "it names " + v + ", which the policy doesn't define in groups"
	case kind == policy.Tag && policy.PlainTag(v):
		if _, ok := l.p.TagOwners[v]; ok {
			return "", ""
		}
		return engine.UnclearName, "it names " + v + ", which the policy doesn't define in tagOwners"
	}
	return engine.UnclearName, "it names " + strconv.Quote(v) + ", and tailsuite can't tell who that is"
}
