package tailscale

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// plainEnv is a variable's name in acceptEnv, with * and ? as Tailscale's docs
// have them.
var plainEnv = regexp.MustCompile(`^[A-Za-z0-9_*?]+$`)

// sshLeftOut says why the engine's copy leaves out an ssh rule, and the
// capability it's for, or "" when the copy can hold it. Tailscale's API rejects
// a whole policy for one ssh rule it doesn't take, and an ssh rule that doesn't
// refuse the run must never cost a result that isn't a login. So the copy holds
// only rules it's sure to take, and the logins the others could be about are
// REFUSED (0065).
func (l *lowerer) sshLeftOut(base string, r policy.SSHRule) (c engine.Capability, why string) {
	switch {
	case strings.TrimSpace(r.Action) == "check":
		return engine.SSHCheck, "Tailscale refuses check mode from a tagged source"
	case strings.Trim(r.Action, " ") != "accept":
		return engine.SSH, "its action is " + strconv.Quote(r.Action) + ", and nobody has checked that Tailscale reads it as accept"
	case l.has(base+"/checkPeriod") && !l.f.IsNull(base+"/checkPeriod"):
		return engine.SSHCheck, "it has a checkPeriod and its action is accept, and Tailscale's docs give one only to a check"
	}
	for _, u := range r.Users {
		if strings.Contains(u, "localpart:") || strings.Contains(u, "@") {
			return engine.SSHLocalpart, "a tagged device has no login (" + u + ")"
		}
	}
	for _, env := range r.AcceptEnv {
		if !plainEnv.MatchString(env) {
			return engine.SSH, "its acceptEnv has " + strconv.Quote(env) + ", and nobody has checked that Tailscale takes it"
		}
	}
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
		}
	}
	return "", ""
}

// sshName is sshLeftOut for one name in an ssh rule's src or dst.
func (l *lowerer) sshName(v string, src bool) (c engine.Capability, why string) {
	kind := policy.KindOf(v, l.p.Hosts)
	switch {
	case v == "autogroup:member" || v == "autogroup:self":
		return engine.AutogroupMember, "it names " + v + ", which needs human users in an API-only tailnet (#21)"
	case v == "autogroup:tagged":
		return engine.AutogroupTagged, "it names autogroup:tagged, and every lab device is tagged while users are lowered to tags (#21)"
	case v == "autogroup:shared":
		return engine.AutogroupShared, "it names autogroup:shared, which API-only tailnets don't have"
	case roleAutogroups[v] != "":
		return engine.RoleAutogroups, "it names " + v + ", and API-only tailnets have no human users"
	case kind == policy.IPSet:
		return engine.IPSets, "it names an IP set (" + v + "), and IP sets are refused until M4"
	case kind == policy.Wildcard || kind == policy.Address || kind == policy.Host || v == "autogroup:danger-all":
		return engine.SSH, "it names " + v + ", and Tailscale's docs give an ssh rule only users, groups, tags and some autogroups"
	case kind == policy.User:
		return "", ""
	case kind == policy.Group && !src:
		return engine.SSH, "it names " + v + " as a destination, and Tailscale's docs disagree about a group there"
	case kind == policy.Group:
		if _, ok := l.p.Groups[v]; ok {
			return "", ""
		}
		return engine.UnclearName, "it names " + strconv.Quote(v) + ", which the policy doesn't define in groups"
	case kind == policy.Tag:
		if _, ok := l.p.TagOwners[v]; ok {
			return "", ""
		}
		return engine.UnclearName, "it names " + strconv.Quote(v) + ", which the policy doesn't define in tagOwners"
	}
	return engine.UnclearName, "it names " + strconv.Quote(v) + ", and tailsuite can't tell what that is"
}
