package tailscale

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// roleAutogroups maps each role autogroup to the lab.yaml role it names.
var roleAutogroups = map[string]string{
	"autogroup:owner":         "owner",
	"autogroup:admin":         "admin",
	"autogroup:it-admin":      "it-admin",
	"autogroup:network-admin": "network-admin",
	"autogroup:billing-admin": "billing-admin",
	"autogroup:auditor":       "auditor",
}

// Tailnet address ranges on Tailscale (Tailscale allocates from 100.64.0.0/10
// and fd7a:115c:a1e0::/48).
var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// TagForUser returns the deterministic tag a login becomes on the
// Tailscale engine (decision 0043): tag:tu-<slug>-<hash>. API-only
// tailnets have no users, so every login gets one tag.
func TagForUser(login string) string {
	local := login
	if i := strings.IndexByte(local, '@'); i >= 0 {
		local = local[:i]
	}
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(local) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash && b.Len() > 0:
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 24 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "user"
	}
	sum := sha256.Sum256([]byte(login))
	return "tag:tu-" + slug + "-" + hex.EncodeToString(sum[:4])
}

// Lower makes the Tailscale engine's copy of the policy (0014, 0016).
// API-only tailnets have no human users, so every user becomes one
// deterministic tag, every group becomes the tags of its member users,
// and each rewrite is recorded. What the engine refuses is removed or
// refuses the run, as headscale's lowering does.
func (e *Engine) Lower(t model.Tailnet) (engine.Lowering, error) {
	return Lower(t)
}

// Lower is the engine's Lower, without an engine.
func Lower(t model.Tailnet) (engine.Lowering, error) {
	if t.Policy == nil {
		return engine.Lowering{}, errors.New("tailscale: the model has no policy")
	}
	l := &lowerer{f: t.Policy, p: &t.Policy.Policy, out: engine.Lowering{Engine: Name}, model: t,
		groupCache: map[string][]string{}, groupBad: map[string]bool{}}
	if !utf8.Valid(l.f.Raw) {
		l.refuse("", "", "the policy contains bytes that aren't valid UTF-8")
	}
	for _, u := range l.f.Unknown {
		l.refuse("", u.Pointer, fmt.Sprintf("tailscale's copy can't carry a policy key it doesn't know, and this one is %s", u.Reason))
	}
	// An ACL's action, a protocol or a port the docs give no form for refuses
	// the run, whatever the engine makes of it: a lab would answer for a policy
	// Tailscale may read another way, or not at all (0055, 0063). So does an ssh
	// rule with a form in 0065's table of refusals.
	for _, u := range l.f.UnreadableForms() {
		c := engine.GrantsACLs
		if u.SSH {
			c = engine.SSH
		}
		l.refuse(c, u.Pointer, u.Reason)
	}
	switch {
	case len(l.p.DefaultSrcPosture) > 0:
		l.refuse(engine.Posture, l.ptr("/defaultSrcPosture"), "defaultSrcPosture applies to every rule, and posture is refused until M4")
	case l.has("/defaultSrcPosture"):
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr("/defaultSrcPosture"), Was: "defaultSrcPosture: []", Now: "(removed)", Reason: "an empty list changes nothing"})
		l.remove("/defaultSrcPosture", "an empty list changes nothing")
	}
	// A section written as null: no engine's reading has been checked for
	// it, and a later patch into a null value would fail or leave a null
	// the API may read differently. Refuse it like a null acls or grants.
	for _, sec := range []string{
		"/acls", "/grants", "/ssh", "/groups", "/tagOwners", "/hosts", "/ipsets",
		"/postures", "/defaultSrcPosture", "/autoApprovers", "/autoApprovers/routes",
		"/autoApprovers/exitNode", "/autoApprovers/services", "/nodeAttrs", "/tests",
		"/sshTests", "/attrConfig", "/externalTailnets", "/derpMap", "/disableIPv4",
		"/oneCGNATRoute", "/randomizeClientPort",
	} {
		if l.f.IsNull(sec) {
			l.refuse("", l.ptr(sec), sec[1:]+" is null, which no engine's reading has been checked for; write a value, or leave it out")
		}
	}
	l.markerSource()
	if l.p.DisableIPv4 {
		l.refuse(engine.IPv4Disabled, l.ptr("/disableIPv4"), "the tailnet has IPv4 disabled, and the lab's probes are IPv4")
	}
	l.checkGroups()

	before := len(l.p.ACLs) + len(l.p.Grants)
	removed, dropped := 0, 0
	for _, section := range []string{"acls", "grants"} {
		n := len(l.p.ACLs)
		if section == "grants" {
			n = len(l.p.Grants)
		}
		for i := n - 1; i >= 0; i-- {
			switch l.rule(section, i) {
			case ruleDropped:
				dropped++
				removed++
			case ruleGone:
				removed++
			}
		}
	}
	for i := len(l.p.SSH) - 1; i >= 0; i-- {
		l.rule("ssh", i)
	}
	if before > 0 && removed == before && dropped > 0 {
		l.refuse("", "", "every rule in acls and grants is left out of the Tailscale engine's copy, some because they need what it can't do; with none left, the lab would deny everything, which isn't the policy")
	}
	l.tagOwners()
	l.autoApprovers()
	l.sections()
	l.groups()
	l.exactSettings()

	if err := l.finish(); err != nil {
		return engine.Lowering{}, err
	}
	return l.out, nil
}

type lowerer struct {
	f     *policy.File
	p     *policy.Policy
	ops   []engine.PatchOp
	out   engine.Lowering
	model model.Tailnet

	groupCache map[string][]string
	groupBad   map[string]bool
}

func (l *lowerer) ptr(canonical string) string {
	if p, ok := l.f.FilePointer(canonical); ok {
		return p
	}
	return canonical
}

func (l *lowerer) has(canonical string) bool {
	_, ok := l.f.FilePointer(canonical)
	return ok
}

func (l *lowerer) refuse(c engine.Capability, ptr, reason string) {
	l.out.Refusals = append(l.out.Refusals, engine.Refusal{Engine: Name, Capability: c, Pointer: ptr, Reason: reason})
}

func (l *lowerer) op(op engine.PatchOp) { l.ops = append(l.ops, op) }

func (l *lowerer) remove(canonical, note string) {
	l.op(engine.PatchOp{Op: "remove", Path: l.ptr(canonical), Note: note})
}

func (l *lowerer) replaceList(canonical string, values []string, note string) {
	b, _ := json.Marshal(values) // strings never fail
	l.op(engine.PatchOp{Op: "replace", Path: l.ptr(canonical), Value: b, Note: note})
}

// ruleLists are a rule's lists of identities, by section: the canonical
// field name, whether it holds host:port entries, and whether it's a
// source.
type ruleList struct {
	field    string
	values   []string
	hostPort bool
	src      bool
}

func (l *lowerer) lists(section string, i int) []ruleList {
	switch section {
	case "acls":
		r := l.p.ACLs[i]
		return []ruleList{{"src", r.Src, false, true}, {"users", r.Users, false, true}, {"dst", r.Dst, true, false}, {"ports", r.Ports, true, false}}
	case "grants":
		r := l.p.Grants[i]
		return []ruleList{{"src", r.Src, false, true}, {"dst", r.Dst, false, false}, {"via", r.Via, false, false}}
	default:
		r := l.p.SSH[i]
		return []ruleList{{"src", r.Src, false, true}, {"dst", r.Dst, false, false}}
	}
}

// What rule did with a rule.
type ruleOutcome int

const (
	ruleKept    ruleOutcome = iota
	ruleGone                // removed exactly: matches no lab device
	ruleDropped             // removed because the engine can't do it: its tests are REFUSED
)

// rule lowers one rule. Rules are visited from the last to the first, so
// removing one doesn't move the pointers of the rules still to come.
func (l *lowerer) rule(section string, i int) ruleOutcome {
	base := "/" + section + "/" + strconv.Itoa(i)
	lists := l.lists(section, i)
	var src, dst []string
	for _, rl := range lists {
		for _, v := range rl.values {
			if rl.hostPort {
				v = stripPort(v)
			}
			if l.tailnetAddress(v) != "" {
				v = "*"
			}
			if rl.src {
				src = append(src, v)
			} else if rl.field != "via" {
				dst = append(dst, v)
			}
		}
	}
	change := func(kind engine.ChangeKind, c engine.Capability, ptr, reason string) {
		l.out.Changes = append(l.out.Changes, engine.Change{Pointer: l.ptr(ptr), Kind: kind, Capability: c, Reason: reason, Src: src, Dst: dst})
	}
	drop := func(c engine.Capability, reason string) ruleOutcome {
		change(engine.Removed, c, base, reason)
		l.remove(base, "the Tailscale engine's copy leaves this rule out: "+reason)
		return ruleDropped
	}

	// An ssh rule that refuses the run already has, in Lower. No other does (0065).
	if section == "ssh" {
		if c, why := l.sshLeftOut(base, l.p.SSH[i]); why != "" {
			return drop(c, why)
		}
	}

	// Whole-rule removals and hard cases first: then nothing else in the
	// rule matters.
	for _, rl := range lists {
		for _, v := range rl.values {
			name := v
			if rl.hostPort {
				name = stripPort(v)
			}
			kind := policy.KindOf(name, l.p.Hosts)
			switch {
			case kind == policy.IPSet:
				return drop(engine.IPSets, "it names an IP set ("+name+"), and IP sets are refused until M4")
			case name == "autogroup:shared":
				return drop(engine.AutogroupShared, "it names autogroup:shared, which API-only tailnets don't have")
			case name == "autogroup:member" || name == "autogroup:self":
				l.refuse(engine.AutogroupMember, l.elemPtr(base, rl.field, rl.values, v), "it names "+name+", which needs human users in an API-only tailnet (#21)")
				return ruleKept
			case name == "autogroup:tagged":
				l.refuse(engine.AutogroupTagged, l.elemPtr(base, rl.field, rl.values, v), "it names autogroup:tagged, and every lab device is tagged while users are lowered to tags (#21)")
				return ruleKept
			case roleAutogroups[name] != "":
				l.refuse(engine.RoleAutogroups, l.elemPtr(base, rl.field, rl.values, v), "it names "+name+", and API-only tailnets have no human users")
				return ruleKept
			}
		}
	}

	// Rewrite identities in every list: users to tags, groups to the tags
	// of their member users.
	for _, rl := range lists {
		canonical := base + "/" + rl.field
		if !l.has(canonical) {
			continue
		}
		values, changed := l.rewriteList(base, rl)
		if changed {
			l.replaceList(canonical, values, "users become tags and groups become the tags of their member users (#6)")
		}
	}

	// Conditions and keys the engine refuses until their milestone, or
	// can't accept in an API-only tailnet.
	switch section {
	case "grants":
		l.srcPosture(base, len(l.p.Grants[i].SrcPosture), change)
		if len(l.p.Grants[i].App) > 0 {
			change(engine.Inexact, engine.AppGrants, base+"/app", "the lab doesn't exercise application capabilities yet (M4)")
		}
	case "acls":
		l.srcPosture(base, len(l.p.ACLs[i].SrcPosture), change)
	case "ssh":
		r := l.p.SSH[i]
		l.srcPosture(base, len(r.SrcPosture), change)
		if l.has(base + "/enforceRecorder") {
			change(engine.Removed, engine.SSHRecording, base+"/enforceRecorder", "SSH session recording is refused: Tailscale has deprecated it")
			l.remove(base+"/enforceRecorder", "SSH session recording is refused: Tailscale has deprecated it")
		}
		if l.has(base + "/recorder") {
			change(engine.Removed, engine.SSHRecording, base+"/recorder", "SSH session recording is refused: Tailscale has deprecated it")
			l.remove(base+"/recorder", "SSH session recording is refused: Tailscale has deprecated it")
		}
	}

	// IPv6 addresses in the tailnet's range name devices by address,
	// which pinned IPv6 can't reproduce.
	if section != "ssh" {
		for _, rl := range lists {
			for j, v := range rl.values {
				name := v
				if rl.hostPort {
					name = stripPort(v)
				}
				if c := l.tailnetAddress(name); c == engine.PinnedIPv6 {
					change(engine.Inexact, c, base+"/"+rl.field+"/"+strconv.Itoa(j),
						"it names "+name+", inside the tailnet's IPv6 range, and pinned IPv6 is refused")
				}
			}
		}
	}

	// The legacy spellings Tailscale doesn't read: users for src, ports
	// for dst. Moved, which is exact.
	if section == "acls" {
		for _, mv := range [][2]string{{"users", "src"}, {"ports", "dst"}} {
			if !l.has(base + "/" + mv[0]) {
				continue
			}
			if l.has(base + "/" + mv[1]) {
				l.refuse("", l.ptr(base), "the rule has both "+mv[0]+" and "+mv[1])
				continue
			}
			from := l.ptr(base + "/" + mv[0])
			to := from[:strings.LastIndex(from, "/")+1] + mv[1]
			l.op(engine.PatchOp{Op: "move", From: from, Path: to, Note: "Tailscale reads only " + mv[1]})
			l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: from, Was: mv[0], Now: mv[1], Reason: "the legacy spelling, which Tailscale doesn't read"})
		}
	}
	return ruleKept
}

// elemPtr is the file pointer of one value in a list, by its value.
func (l *lowerer) elemPtr(base, field string, values []string, v string) string {
	for i, x := range values {
		if x == v {
			if p, ok := l.f.FilePointer(base + "/" + field + "/" + strconv.Itoa(i)); ok {
				return p
			}
			return base + "/" + field + "/" + strconv.Itoa(i)
		}
	}
	return base
}

// rewriteList turns one rule list's users and groups into tags. It
// records each rewrite. Host:port entries keep their suffix for ACL dst
// and ports lists.
func (l *lowerer) rewriteList(base string, rl ruleList) ([]string, bool) {
	var out []string
	changed := false
	for i, v := range rl.values {
		name, suffix := v, ""
		if rl.hostPort {
			name = stripPort(v)
			suffix = strings.TrimPrefix(v, name)
		}
		ptr := base + "/" + rl.field + "/" + strconv.Itoa(i)
		if p, ok := l.f.FilePointer(ptr); ok {
			ptr = p
		}
		switch policy.KindOf(name, l.p.Hosts) {
		case policy.User:
			tag := TagForUser(name)
			changed = true
			out = append(out, tag+suffix)
			l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: ptr, Was: name, Now: tag, Reason: l.userReason(name)})
		case policy.Group:
			tags, ok := l.expandGroup(name)
			if !ok {
				// checkGroups already refused the run.
				return nil, false
			}
			changed = true
			for _, tag := range tags {
				out = append(out, tag+suffix)
			}
			l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: ptr, Was: name, Now: strings.Join(tags, ", "),
				Reason: l.groupReason(name)})
		default:
			out = append(out, v)
		}
	}
	return out, changed
}

// placeholder is why a rewrite isn't exact: the pairs the name could touch
// are REFUSED by the planner.
const placeholder = "this only holds its place, and a test it could touch is REFUSED (0056)"

// userReason is why a login became a tag. One that can't be read as one
// person's could be anybody, so its tag is never called exact.
func (l *lowerer) userReason(login string) string {
	if l.model.OneLogin(login) {
		return "API-only tailnets have no users; every user becomes one tag (#6)"
	}
	return "tailsuite can't read it as one person's login, so nobody can say whose devices it names: " + placeholder
}

// groupReason is the same for a group.
func (l *lowerer) groupReason(name string) string {
	if policy.PlainGroup(name) && !slices.ContainsFunc(l.p.Groups[name], func(m string) bool { return !l.model.OneLogin(m) }) {
		return "API-only tailnets have no groups; a group becomes the tags of its member users (#6)"
	}
	return "tailsuite can't read its name or one of its members exactly, so nobody can say whose devices it names: " + placeholder
}

// checkGroups refuses nested or unresolvable groups and user references
// inside application payloads, which the rewrite can't see into. An ssh rule
// that names an undefined group is left out instead, and so is a route approver.
func (l *lowerer) checkGroups() {
	for _, r := range l.f.References() {
		if r.Role == "defines" || r.Role == "member" || r.Role == "approver" || r.Role == "test-src" || l.underTests(r.Pointer) || l.underSSH(r.Pointer) {
			continue
		}
		switch r.Kind {
		case policy.Group:
			l.expandGroup(r.Value)
		case policy.User:
			if r.Role == "payload" || r.Role == "payload-key" {
				l.refuse(engine.UsersGroups, r.Pointer, "it names the user "+r.Value+" inside an application payload, which the users-to-tags rewrite can't reach; a rewrite it can't see would enforce a different policy")
			}
		}
	}
	// Validate every group that is defined, so nested or unresolvable ones
	// are refused before anything starts.
	names := make([]string, 0, len(l.p.Groups))
	for name := range l.p.Groups {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		l.expandGroup(name)
	}
}

func (l *lowerer) underTests(ptr string) bool {
	lower := strings.ToLower(ptr)
	return strings.HasPrefix(lower, "/tests") || strings.HasPrefix(lower, "/sshtests")
}

// underSSH says whether a place in the file is in an ssh rule.
func (l *lowerer) underSSH(ptr string) bool { return strings.HasPrefix(ptr, l.ptr("/ssh")+"/") }

func (l *lowerer) expandGroup(name string) ([]string, bool) {
	if tags, ok := l.groupCache[name]; ok {
		return tags, true
	}
	if l.groupBad[name] {
		return nil, false
	}
	members, ok := l.p.Groups[name]
	refuse := func(reason string) ([]string, bool) {
		l.groupBad[name] = true
		l.refuse(engine.UsersGroups, l.ptr("/groups/"+escape(name)), reason)
		return nil, false
	}
	if !ok {
		return refuse("the group " + name + " isn't defined in groups")
	}
	if len(members) == 0 {
		return refuse("the group " + name + " has no members to lower to tags")
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range members {
		switch policy.KindOf(m, l.p.Hosts) {
		case policy.User:
			if !policy.LoginShaped(m) {
				return refuse("the group " + name + " contains " + m + ", which isn't a login as Tailscale's docs write one, so it can't be lowered to a tag; write the login in full, such as alice@example.com")
			}
			t := TagForUser(m)
			if !seen[t] {
				out = append(out, t)
				seen[t] = true
			}
		case policy.Group:
			return refuse("the group " + name + " contains the nested group " + m + ", which the M1 rewrite refuses (#21)")
		default:
			return refuse("the group " + name + " contains " + m + ", which isn't a user login and can't be lowered to a tag")
		}
	}
	l.groupCache[name] = out
	return out, true
}

// srcPosture removes a rule's posture condition: the condition, not the
// rule (0016). An empty list changes nothing, so its removal is exact.
func (l *lowerer) srcPosture(base string, n int, change func(engine.ChangeKind, engine.Capability, string, string)) {
	switch {
	case n > 0:
		change(engine.Removed, engine.Posture, base+"/srcPosture", "posture is refused until M4")
		l.remove(base+"/srcPosture", "posture is refused until M4; the tests this rule could touch are REFUSED")
	case l.has(base + "/srcPosture"):
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr(base + "/srcPosture"), Was: "srcPosture: []", Now: "(removed)", Reason: "an empty list changes nothing"})
		l.remove(base+"/srcPosture", "an empty list changes nothing")
	}
}

// markerSource refuses a policy with a rule whose source is exactly the
// readiness marker's address, bare or /32, or a host for it: the wait
// couldn't tell that rule from the marker. An ssh rule is no matter: the wait
// reads what the network rules let through.
func (l *lowerer) markerSource() {
	for _, r := range l.f.References() {
		if r.Role == "src" && !l.underSSH(r.Pointer) && engine.IsMarkerSource(r.Value, l.p.Hosts) {
			l.refuse("", r.Pointer, "the rule's source is "+r.Value+", tailsuite's readiness marker's address; the lab couldn't tell the rule from the marker")
		}
	}
}

// tailnetAddress returns the capability for an address inside the
// tailnet's ranges, short of the whole range. IPv4 is native on Tailscale
// (pinned by API), and IPv6 is refused (PinnedIPv6).
func (l *lowerer) tailnetAddress(name string) engine.Capability {
	if a, ok := l.p.Hosts[name]; ok {
		name = a
	}
	var p netip.Prefix
	if a, err := netip.ParseAddr(name); err == nil {
		p = netip.PrefixFrom(a, a.BitLen())
	} else if q, err := netip.ParsePrefix(name); err == nil {
		p = q.Masked()
	} else if lo, hi, ok := strings.Cut(name, "-"); ok {
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil {
			return ""
		}
		for _, r := range []netip.Prefix{tailnetV4, tailnetV6} {
			if a.Compare(r.Addr()) <= 0 && lastAddr(r).Compare(b) <= 0 {
				continue // the range covers the whole tailnet range
			}
			if a.Compare(lastAddr(r)) <= 0 && r.Addr().Compare(b) <= 0 {
				if r == tailnetV6 {
					return engine.PinnedIPv6
				}
				return engine.PinnedIPv4
			}
		}
		return ""
	} else {
		return ""
	}
	for _, r := range []netip.Prefix{tailnetV4, tailnetV6} {
		if p.Overlaps(r) && (p.Bits() > r.Bits() || !p.Contains(r.Addr())) {
			if r == tailnetV6 {
				return engine.PinnedIPv6
			}
			return engine.PinnedIPv4
		}
	}
	return ""
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range a {
		for b := 0; b < 8; b++ {
			if i*8+b >= bits {
				a[i] |= 0x80 >> b
			}
		}
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// tagOwners rewrites tag owners in an API-only tailnet. Every owner that
// isn't a tag (users, groups, role autogroups) becomes [], the tailnet's
// all-scope client: tags come from tofu/ and the engine, never from a
// device asking, so who owns a tag can't change who reaches what. Every
// tag the lab's devices or the policy names is defined with [].
func (l *lowerer) tagOwners() {
	for _, tag := range sortedKeys(l.p.TagOwners) {
		owners := l.p.TagOwners[tag]
		rewrite := false
		for _, o := range owners {
			if policy.KindOf(o, l.p.Hosts) != policy.Tag {
				rewrite = true
				break
			}
		}
		if !rewrite {
			continue
		}
		canonical := "/tagOwners/" + escape(tag)
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr(canonical), Was: strings.Join(owners, ", "), Now: "[]",
			Reason: "API-only tailnets have no users, groups or role owners; tags come from tofu/ and the engine, and the all-scope client owns them (#6)"})
		l.replaceList(canonical, []string{}, "API-only tailnet tag owners become the tailnet's all-scope client")
	}
	wanted := map[string]bool{}
	for tag := range l.p.TagOwners {
		wanted[tag] = true
	}
	for _, d := range l.model.Devices {
		for _, tag := range d.Tags {
			wanted[tag] = true
		}
		if d.User != "" {
			wanted[TagForUser(d.User)] = true
		}
	}
	for _, u := range l.model.Users {
		wanted[TagForUser(u.Login)] = true
	}
	for _, tag := range l.policyTags() {
		wanted[tag] = true
	}
	for _, u := range l.policyUsers() {
		wanted[TagForUser(u)] = true
	}
	var missing []string
	for tag := range wanted {
		if _, ok := l.p.TagOwners[tag]; !ok {
			missing = append(missing, tag)
		}
	}
	slices.Sort(missing)
	if len(missing) == 0 {
		return
	}
	absent := map[string][]string{}
	for _, tag := range missing {
		absent[tag] = []string{}
	}
	if !l.has("/tagOwners") {
		b, _ := json.Marshal(absent)
		l.op(engine.PatchOp{Op: "add", Path: "/tagOwners", Value: b, Note: "define every tag the lab's devices or policy names; the all-scope client owns them in an API-only tailnet"})
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: "/tagOwners", Was: "(absent)", Now: strings.Join(missing, ", "),
			Reason: "API-only tailnets need every tag defined; the all-scope client owns them (#6)"})
		return
	}
	base := l.ptr("/tagOwners")
	for _, tag := range missing {
		l.op(engine.PatchOp{Op: "add", Path: base + "/" + escape(tag), Value: json.RawMessage("[]"),
			Note: "define a tag the lab's devices or policy names; the all-scope client owns it in an API-only tailnet"})
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: base + "/" + escape(tag), Was: "(absent)", Now: "[]",
			Reason: "API-only tailnets need every tag defined; the all-scope client owns them (#6)"})
	}
}

// policyTags are the tags the policy names, but for those in its tests and ssh
// rules. The copy has no tests, and only ssh rules whose tags the policy defines
// itself. A tag defined for one that's left out could be a name Tailscale
// doesn't take, and then it would refuse the whole copy.
func (l *lowerer) policyTags() []string {
	var out []string
	for _, r := range l.f.References() {
		if r.Kind == policy.Tag && !l.underTests(r.Pointer) && !l.underSSH(r.Pointer) {
			out = append(out, r.Value)
		}
	}
	return out
}

// policyUsers are all users named in the policy.
func (l *lowerer) policyUsers() []string {
	var out []string
	for _, r := range l.f.References() {
		if r.Kind == policy.User {
			out = append(out, r.Value)
		}
	}
	return out
}

// autoApprovers lowers users and groups among route approvers to tags. One that
// no tag can stand for is left out: which routes are on goes by tofu/ (0066), so
// that touches no path. Services are refused until a later milestone.
func (l *lowerer) autoApprovers() {
	lower := func(canonical string, values []string) {
		var out []string
		changed := false
		rewrite := func(i int, tags []string, reason string) {
			now := strings.Join(tags, ", ")
			if len(tags) == 0 {
				now = "(removed)"
			}
			l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr(canonical + "/" + strconv.Itoa(i)), Was: values[i], Now: now, Reason: reason})
			out, changed = append(out, tags...), true
		}
		for i, v := range values {
			switch policy.KindOf(v, l.p.Hosts) {
			case policy.User:
				rewrite(i, []string{TagForUser(v)}, l.userReason(v))
			case policy.Group:
				if _, defined := l.p.Groups[v]; !defined {
					rewrite(i, nil, "the group "+v+" isn't defined in groups, so nobody can say whom it names; the lab's routes go by tofu/, not by who may approve them")
				} else if tags, ok := l.expandGroup(v); ok {
					rewrite(i, tags, l.groupReason(v))
				}
			case policy.Autogroup:
				if roleAutogroups[v] != "" || v == "autogroup:member" || v == "autogroup:self" || v == "autogroup:tagged" {
					rewrite(i, nil, "an API-only tailnet has no human users for "+v+" to name; the lab's routes go by tofu/, not by who may approve them")
					continue
				}
				out = append(out, v)
			default:
				out = append(out, v)
			}
		}
		switch {
		case !changed:
		case len(out) == 0:
			l.remove(canonical, "no approver is left that an API-only tailnet can name")
		default:
			l.replaceList(canonical, out, "users become tags, groups become the tags of their member users (#6), and an approver that no tag can stand for is left out")
		}
	}
	for _, route := range sortedKeys(l.p.AutoApprovers.Routes) {
		lower("/autoApprovers/routes/"+escape(route), l.p.AutoApprovers.Routes[route])
	}
	if l.has("/autoApprovers/exitNode") {
		lower("/autoApprovers/exitNode", l.p.AutoApprovers.ExitNode)
	}
	if l.has("/autoApprovers/services") {
		l.out.Changes = append(l.out.Changes, engine.Change{Pointer: l.ptr("/autoApprovers/services"), Kind: engine.Removed, Capability: engine.Services, Reason: "services are refused"})
		l.remove("/autoApprovers/services", "services are refused")
	}
}

// sections removes the sections and entries the engine refuses until
// their milestone, or can't accept in an API-only tailnet.
func (l *lowerer) sections() {
	refsUnder := func(canonical string) []string {
		var out []string
		prefix := l.ptr(canonical) + "/"
		for _, r := range l.f.References() {
			if strings.HasPrefix(r.Pointer, prefix) && r.Role != "defines" {
				out = append(out, r.Value)
			}
		}
		return out
	}
	type section struct {
		canonical string
		c         engine.Capability
		reason    string
		touches   bool
	}
	for _, s := range []section{
		{"/tests", engine.PolicyTests, "tailsuite runs the policy's own tests itself, with real traffic (0015)", false},
		{"/sshTests", engine.PolicyTests, "tailsuite runs the policy's own tests itself, with real traffic (0015)", false},
		{"/ipsets", engine.IPSets, "IP sets are refused until M4; the rules that name one are left out too", false},
		{"/postures", engine.Posture, "posture is refused until M4; the conditions that name one are left out too", false},
		{"/attrConfig", engine.AttrConfig, "API-only tailnets in this test organization aren't permitted to use attrConfig (research 0006); #57 settles it", true},
		{"/externalTailnets", engine.ExternalTailnets, "API-only tailnets have no external tailnets to share with", true},
	} {
		if !l.has(s.canonical) {
			continue
		}
		c := engine.Change{Pointer: l.ptr(s.canonical), Kind: engine.Removed, Capability: s.c, Reason: s.reason}
		if s.touches {
			c.Targets = refsUnder(s.canonical)
		}
		l.out.Changes = append(l.out.Changes, c)
		l.remove(s.canonical, s.reason)
	}
	if l.has("/nodeAttrs") {
		for i, a := range l.p.NodeAttrs {
			targets := a.Target
			if targets == nil {
				targets = []string{"*"} // missing or null: nobody says whose devices it's for
			}
			c := engine.NodeAttrs
			if slices.Contains(a.Attr, "funnel") {
				c = engine.Funnel
			}
			reason := "node attributes are refused; #57 settles them in API-only tailnets"
			if c == engine.Funnel {
				reason = "the baseline check reads Funnel from the policy file (0053); #57 settles nodeAttrs in API-only tailnets"
			}
			l.out.Changes = append(l.out.Changes, engine.Change{Pointer: l.ptr("/nodeAttrs/" + strconv.Itoa(i)), Kind: engine.Removed, Capability: c, Reason: reason, Targets: targets})
		}
		l.remove("/nodeAttrs", "node attributes are refused")
	}
}

// groups removes the group definitions after every reference has been
// rewritten to tags.
func (l *lowerer) groups() {
	if !l.has("/groups") {
		return
	}
	l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr("/groups"), Was: "groups", Now: "(removed)",
		Reason: "every group reference was rewritten to the tags of its member users (#6)"})
	l.remove("/groups", "every group reference was rewritten to the tags of its member users")
}

// exactSettings removes settings that don't change who reaches what.
func (l *lowerer) exactSettings() {
	for _, s := range []struct{ canonical, reason string }{
		{"/derpMap", "the lab uses Tailscale's own DERP service"},
		{"/oneCGNATRoute", "a client routing preference, the same for every device in the lab"},
		{"/disableIPv4", "false is the default"},
	} {
		if !l.has(s.canonical) {
			continue
		}
		l.out.Rewrites = append(l.out.Rewrites, engine.Rewrite{Pointer: l.ptr(s.canonical), Was: s.canonical[1:], Now: "(removed)", Reason: s.reason})
		l.remove(s.canonical, s.reason)
	}
}

// finish applies the patch, and checks that the copy still parses and
// holds no users or groups.
func (l *lowerer) finish() error {
	if l.out.Refused() {
		l.ops = nil
		l.out.Policy = nil
		return nil
	}
	l.out.Patch = l.ops
	out, err := engine.ApplyPatch(l.f.Raw, l.ops)
	if err != nil {
		return fmt.Errorf("tailscale: lowering: %w", err)
	}
	cf, err := policy.Parse(out)
	if err != nil {
		return fmt.Errorf("tailscale: lowering made a policy that doesn't parse: %w", err)
	}
	for _, r := range cf.References() {
		switch r.Kind {
		case policy.User:
			return fmt.Errorf("tailscale: lowering left a user (%s) at %s", r.Value, r.Pointer)
		case policy.Group:
			if r.Role != "defines" && r.Role != "member" {
				return fmt.Errorf("tailscale: lowering left a group (%s) at %s", r.Value, r.Pointer)
			}
		}
	}
	l.out.Policy = out
	return nil
}

// stripPort drops a host:port entry's port. It mirrors the policy
// package's, which a test checks.
func stripPort(v string) string {
	if strings.HasPrefix(v, "[") {
		if end := strings.Index(v, "]"); end > 0 {
			return v[1:end]
		}
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return v
	}
	if i := strings.LastIndex(v, ":"); i >= 0 {
		return v[:i]
	}
	return v
}

func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
