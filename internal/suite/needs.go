package suite

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Needs is what one device pair of a test needs (0016).
type Needs struct {
	// All is every capability the pair needs, sorted: the needs: labels.
	All []engine.Capability
	// Refused says why the pair is REFUSED on the engine: a need the
	// engine refuses, or a change in its copy of the policy that could
	// touch the pair. Empty means the pair can run.
	Refused []string
	// Refusals are the same reasons, one each, as fields, for the UI to
	// say in plain words.
	Refusals []Refusal
	// OpenProvable says traffic that gets through proves the pair's path is
	// open, even when Refused isn't empty: every reason there is a whole
	// rule the engine's copy leaves out. A rule only ever allows, so a copy
	// without some of them allows no more than the policy does. Traffic
	// that's blocked still proves nothing: a rule left out might allow it.
	OpenProvable bool
	// SSHRules are the ssh rules that could let the test's login in, as the
	// planner reads them, by their pointers, such as /ssh/0. It's empty for a test
	// with no login, since an ssh rule opens no network path (0065). For a pair
	// that isn't REFUSED each one surely does let it in, so the runner doubts a
	// login that gets in with none, and one that's turned down with some: the
	// engine may read a rule in another way than it's written (0067).
	SSHRules []string
	// SSHChecks are those of SSHRules that hold the login up with an SSH check. One is
	// enough: a check comes before every accept rule, wherever it's written (0075).
	SSHChecks []string
}

// Refusal is one reason a pair is REFUSED.
type Refusal struct {
	// Engine is the engine that can't do it. It's empty with UnclearName,
	// which no engine could prove.
	Engine     string            `json:"engine,omitempty"`
	Capability engine.Capability `json:"capability"`
	// Rule is the place in the policy the reason comes from, as a pointer
	// such as /grants/2 or /defaultSrcPosture, or "" when it's the test's
	// own need.
	Rule string `json:"rule,omitempty"`
	// Change is how the engine's copy of the policy treats the rule,
	// "leaves out" or "can't reproduce", or "" when the engine refuses
	// the capability outright.
	Change string `json:"change,omitempty"`
	// Reason is set with UnclearName: which name can't be read, why, and
	// what to write instead. The rule is its subject, when there's one.
	Reason string `json:"reason,omitempty"`
}

// UnclearName is the capability a pair is REFUSED for when a name could be
// one of its devices and tailsuite can't tell (decision 0056).
const UnclearName = engine.UnclearName

// Why a pair is REFUSED, as a cause code in the results.
const (
	// CauseEngine: the engine can't do something the pair depends on. A name
	// may be unclear too.
	CauseEngine = "engine"
	// CauseUnclearName: only that a name can't be told, on any engine.
	CauseUnclearName = string(UnclearName)
)

// Cause is why the pair is REFUSED.
func (n Needs) Cause() string {
	if len(n.Refusals) > 0 && !slices.ContainsFunc(n.Refusals, func(r Refusal) bool { return r.Capability != UnclearName }) {
		return CauseUnclearName
	}
	return CauseEngine
}

// unclear says whether a name is among the reasons.
func (n Needs) unclear() bool {
	return slices.ContainsFunc(n.Refusals, func(r Refusal) bool { return r.Capability == UnclearName })
}

var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// Planner computes needs against one engine's capabilities and lowering.
type Planner struct {
	t    model.Tailnet
	r    *Resolver
	caps engine.Capabilities
	low  engine.Lowering
	// leftOut are the rules the engine's copy leaves out whole, by their
	// pointer as rule.pointer gives it. leftOutAt are the same places in
	// the file's own spelling, as the lowering's changes give them.
	leftOut   map[string]bool
	leftOutAt map[string]bool
}

// NewPlanner computes needs for an engine.
func NewPlanner(t model.Tailnet, caps engine.Capabilities, low engine.Lowering) *Planner {
	pl := &Planner{t: t, r: NewResolver(t), caps: caps, low: low}
	pl.findLeftOut()
	return pl
}

// findLeftOut finds the rules the engine's copy leaves out whole: those a
// removal points at (engine.Change). A removal inside a rule, such as its
// posture condition, leaves a rule that allows more than the user's, so it
// doesn't count. Nor does an ACL whose action isn't accept, or an ssh rule that
// demands a check: Tailscale reads those first, so without one an accept rule
// could let in a login that the policy holds up.
func (pl *Planner) findLeftOut() {
	pl.leftOut, pl.leftOutAt = map[string]bool{}, map[string]bool{}
	if pl.t.Policy == nil {
		return
	}
	removed := map[string]bool{}
	for _, c := range pl.low.Changes {
		if c.Kind == engine.Removed {
			removed[c.Pointer] = true
		}
	}
	pol := &pl.t.Policy.Policy
	for _, r := range pl.rules(pol) {
		if r.section == "acls" && pol.ACLs[r.index].Action != "accept" || r.check {
			continue
		}
		if at := pl.filePointer(r.pointer()); removed[at] {
			pl.leftOut[r.pointer()], pl.leftOutAt[at] = true, true
		}
	}
}

// filePointer is a rule's pointer in the file's own spelling, as the
// lowerings write it.
func (pl *Planner) filePointer(canonical string) string {
	if at, ok := pl.t.Policy.FilePointer(canonical); ok {
		return at
	}
	return canonical
}

// otherLogin says whether a place, in the file's own spelling, is an ssh rule or
// in one, and that rule can't be about the test: it has no login, since an ssh
// rule opens no network path (0065), or the rule is for other logins.
func (pl *Planner) otherLogin(t Test, at string) bool {
	if pl.t.Policy == nil || !strings.HasPrefix(at, pl.filePointer("/ssh")+"/") {
		return false
	}
	i, ok := pl.sshRuleAt(at)
	return t.SSH == "" || ok && !readUsers(pl.t.Policy.Policy.SSH[i].Users, t.SSH).could
}

// needsServer says whether a test is about Tailscale's SSH server on a device:
// a login always is, and so is any path to TCP port 22 of a device that runs
// one. An engine that can't run it yet has nothing listening there.
func (pl *Planner) needsServer(t Test, p Pair) bool {
	if t.SSH != "" {
		return true
	}
	d, ok := pl.t.Device(p.To)
	return ok && d.SSH && t.Port == 22 && (len(t.Protocols) == 0 || slices.Contains(t.Protocols, "tcp"))
}

// Needs computes what a pair of a test needs. It always over-approximates
// (0016): every rule that could match the pair's source and destination
// counts, ignoring ports and conditions. A rule that may name one of them,
// when tailsuite can't tell, refuses the pair: the lab may read the name
// another way than Tailscale does (0056). An ssh rule counts only for a test
// with a login, since it opens no network path (0065), and only when it could be
// about that login (#221).
func (pl *Planner) Needs(t Test, p Pair) Needs {
	type reason struct{ why, rule string }
	need := map[engine.Capability]reason{}
	n := Needs{OpenProvable: true}
	add := func(c engine.Capability, why, rule string) {
		// Every rule counts here, not only the first that needs c.
		if pl.caps.Support(c) == engine.Refused && !pl.leftOut[rule] {
			n.OpenProvable = false
		}
		if _, ok := need[c]; !ok {
			need[c] = reason{why, rule}
		}
	}
	// The test's own.
	for c, why := range pl.machineNeeds(p.To) {
		add(c, why, "")
	}
	if pl.needsServer(t, p) {
		why := "it's an SSH login"
		if t.SSH == "" {
			why = "port 22 on " + p.To + " is its Tailscale SSH server"
		}
		add(engine.SSH, why, "")
	}
	if t.SSH != "" {
		if t.Expect == Check {
			add(engine.SSHCheck, "it expects an SSH check", "")
		}
		if strings.HasPrefix(t.SSH, "localpart:") {
			add(engine.SSHLocalpart, "its login is tied to the source's login", "")
		}
	}
	if pl.t.Policy != nil && len(pl.t.Policy.Policy.DefaultSrcPosture) > 0 {
		add(engine.Posture, "the policy's defaultSrcPosture applies to every rule", "/defaultSrcPosture")
	}
	if len(t.When) > 0 {
		add(engine.Posture, "it pins a device condition (when)", "")
	}

	// Every rule that could match the pair.
	type unread struct {
		rule rule
		why  []string
	}
	var unclear []unread
	if pl.t.Policy != nil {
		pol := &pl.t.Policy.Policy
		for _, r := range pl.rules(pol) {
			users := usersReading{}
			if r.section == "ssh" {
				if pl.otherLogin(t, pl.filePointer(r.pointer())) {
					continue
				}
				users = readUsers(pol.SSH[r.index].Users, t.SSH)
			}
			src, dst := pl.side(r.src, AsSource, p.From), pl.destination(r.dst, p)
			own := dst.Naming == NamesNot && r.section == "ssh" && pl.reachesOwn(r, p)
			if src.Naming == NamesNot || dst.Naming == NamesNot && !own {
				continue
			}
			if r.section == "ssh" {
				n.SSHRules = append(n.SSHRules, r.pointer())
				if r.check {
					n.SSHChecks = append(n.SSHChecks, r.pointer())
				}
			}
			for c, why := range pl.ruleNeeds(r) {
				add(c, why, r.pointer())
			}
			if users.ownName != "" {
				why := fmt.Sprintf("SSH rule %s ties logins to the source's own (%s)", r.pointer(), users.ownName)
				if own {
					why += ", and may let them in to that user's other devices too"
				}
				add(engine.SSHLocalpart, why, r.pointer())
			}
			u := unread{rule: r}
			if users.why != "" {
				u.why = append(u.why, users.why)
			}
			for _, s := range []struct {
				reading
				entries
				side   Side
				device string
			}{{src, r.src, AsSource, p.From}, {dst, r.dst, AsDestination, p.To}} {
				why := s.why
				if s.Naming != MayName {
					why = pl.unknownForm(s.entries, s.side, s.device)
				}
				if why != "" {
					u.why = append(u.why, why)
				}
			}
			for _, v := range r.via {
				c, ok := pl.entryNeed(v, AsDestination)
				if ok && c == UnclearName || strings.HasPrefix(v, "tag:") && !policy.PlainTag(v) {
					u.why = append(u.why, fmt.Sprintf("routes via %s, and tailsuite can't tell what that is: %s", quoteOdd(v), unknownForm().why))
					break
				}
			}
			if len(u.why) > 0 {
				unclear = append(unclear, u)
			}
		}
	}

	for c := range need {
		n.All = append(n.All, c)
	}
	slices.Sort(n.All)
	for _, c := range n.All {
		if pl.caps.Support(c) == engine.Refused {
			n.Refused = append(n.Refused, fmt.Sprintf("%s refuses %s: %s", pl.low.Engine, c, need[c].why))
			n.Refusals = append(n.Refusals, Refusal{Engine: pl.low.Engine, Capability: c, Rule: need[c].rule})
		}
	}
	// The engine's copy of the policy: every change that could touch the
	// pair refuses it, whatever the capability's row says.
	var touched []string
	for _, c := range pl.low.Changes {
		if pl.otherLogin(t, c.Pointer) {
			continue
		}
		if pl.changeTouches(c, p) || pl.changeReachesOwn(c, p) {
			if c.Capability == UnclearName {
				// The name's own reason, below, says more.
				if !slices.ContainsFunc(unclear, func(u unread) bool { return pl.filePointer(u.rule.pointer()) == c.Pointer }) {
					n.OpenProvable = n.OpenProvable && pl.leftOutAt[c.Pointer]
					n.Refused = append(n.Refused, pl.changed(c))
					n.Refusals = append(n.Refusals, Refusal{Capability: UnclearName, Rule: c.Pointer, Change: verb(c.Kind), Reason: strings.TrimPrefix(c.Reason, "it ")})
				}
				continue
			}
			touched = append(touched, c.Pointer)
			if c.Kind != engine.Removed || !pl.leftOutAt[c.Pointer] {
				n.OpenProvable = false
			}
			n.Refused = append(n.Refused, pl.changed(c))
			n.Refusals = append(n.Refusals, Refusal{Engine: pl.low.Engine, Capability: c.Capability, Rule: c.Pointer, Change: verb(c.Kind)})
		}
	}
	// A rule that may name the pair refuses it too. One of the engine's
	// changes in that rule says more, so then it's the only reason.
	for _, u := range unclear {
		at := pl.filePointer(u.rule.pointer())
		if slices.ContainsFunc(touched, func(c string) bool { return c == at || strings.HasPrefix(c, at+"/") }) {
			continue
		}
		for _, why := range u.why {
			pl.refuseUnclear(&n, u.rule.pointer(), why)
		}
	}
	return n
}

// refuseUnclear refuses a pair for a name that can't be told: in the rule at
// a pointer, or in the test itself when that's "".
func (pl *Planner) refuseUnclear(n *Needs, rule, why string) {
	if !pl.leftOut[rule] {
		n.OpenProvable = false
	}
	said := why
	if rule != "" {
		said = "rule " + rule + " " + why
	}
	n.Refused = append(n.Refused, said)
	n.Refusals = append(n.Refusals, Refusal{Capability: UnclearName, Rule: rule, Reason: why})
}

// changed says what the engine's copy of the policy does to a rule, and why.
func (pl *Planner) changed(c engine.Change) string {
	return fmt.Sprintf("%s's copy of the policy %s %s (%s): %s", pl.low.Engine, verb(c.Kind), c.Pointer, c.Capability, c.Reason)
}

// whyLeftOut is why the engine's copy leaves out a whole rule, given by its
// pointer in the file's own spelling, and the cause code for it. Both are ""
// when the lab holds it.
func (pl *Planner) whyLeftOut(at string) (why, cause string) {
	if !pl.leftOutAt[at] {
		return "", ""
	}
	i := slices.IndexFunc(pl.low.Changes, func(c engine.Change) bool { return c.Kind == engine.Removed && c.Pointer == at })
	if cause = CauseEngine; pl.low.Changes[i].Capability == UnclearName {
		cause = CauseUnclearName
	}
	return pl.changed(pl.low.Changes[i]), cause
}

func verb(k engine.ChangeKind) string {
	if k == engine.Inexact {
		return "can't reproduce"
	}
	return "leaves out"
}

type rule struct {
	section string
	index   int
	src     entries
	dst     entries
	via     []string
	posture bool
	app     bool
	check   bool // an ssh rule that may hold a login up
}

// entries are what one side of a rule names. missing is set, to the field's
// name, when the rule doesn't have it, or has a null there: nobody says what
// that means. An empty list is nobody.
type entries struct {
	names   []string
	missing string
}

// entries reads a rule's field, and an ACL's older spelling of it.
func (pl *Planner) entries(at, field string, list []string, older string, more []string) entries {
	e := entries{names: slices.Concat(list, more)}
	f := pl.t.Policy
	if list == nil && more == nil || f.IsNull(at+"/"+field) || older != "" && f.IsNull(at+"/"+older) {
		e.missing = field
	}
	return e
}

func (pl *Planner) rules(p *policy.Policy) []rule {
	var out []rule
	for i, a := range p.ACLs {
		r := rule{section: "acls", index: i, posture: len(a.SrcPosture) > 0}
		r.src = pl.entries(r.pointer(), "src", a.Src, "users", a.Users)
		r.dst = pl.entries(r.pointer(), "dst", a.Dst, "ports", a.Ports)
		for j, d := range r.dst.names {
			r.dst.names[j], _ = policy.CutPorts(d)
		}
		out = append(out, r)
	}
	for i, g := range p.Grants {
		r := rule{section: "grants", index: i, via: g.Via, posture: len(g.SrcPosture) > 0, app: len(g.App) > 0}
		r.src, r.dst = pl.entries(r.pointer(), "src", g.Src, "", nil), pl.entries(r.pointer(), "dst", g.Dst, "", nil)
		out = append(out, r)
	}
	for i := range p.SSH {
		out = append(out, pl.sshRule(i))
	}
	return out
}

func (pl *Planner) sshRule(i int) rule {
	s := pl.t.Policy.Policy.SSH[i]
	r := rule{section: "ssh", index: i, posture: len(s.SrcPosture) > 0, check: asksForACheck(s)}
	r.src, r.dst = pl.entries(r.pointer(), "src", s.Src, "", nil), pl.entries(r.pointer(), "dst", s.Dst, "", nil)
	return r
}

// pointer is the rule's place in the policy: /grants/2.
func (r rule) pointer() string { return fmt.Sprintf("/%s/%d", r.section, r.index) }

// ruleNeeds is what a rule uses, by capability.
func (pl *Planner) ruleNeeds(r rule) map[engine.Capability]string {
	where := r.pointer()
	out := map[engine.Capability]string{engine.GrantsACLs: "rule " + where}
	if r.section == "ssh" {
		out[engine.SSH] = "SSH rule " + where
	}
	// An accept rule with a checkPeriod asks for none: each engine's copy leaves it out,
	// for the way it's written.
	if r.check && strings.TrimSpace(pl.t.Policy.Policy.SSH[r.index].Action) != "accept" {
		out[engine.SSHCheck] = "SSH rule " + where + " asks for a check"
	}
	need := func(names []string, side Side) {
		for _, e := range names {
			// An unclear name isn't something an engine lacks.
			if c, ok := pl.entryNeed(e, side); ok && c != UnclearName {
				out[c] = fmt.Sprintf("rule %s names %s", where, e)
			}
		}
	}
	need(r.src.names, AsSource)
	need(slices.Concat(r.dst.names, r.via), AsDestination)
	if len(r.via) > 0 {
		out[engine.Via] = fmt.Sprintf("rule %s routes via %s", where, strings.Join(r.via, ", "))
	}
	if r.posture {
		out[engine.Posture] = fmt.Sprintf("rule %s has a posture condition", where)
	}
	if r.app {
		out[engine.AppGrants] = fmt.Sprintf("rule %s grants application capabilities", where)
	}
	return out
}

func (pl *Planner) hosts() map[string]string {
	if pl.t.Policy == nil {
		return nil
	}
	return pl.t.Policy.Policy.Hosts
}

// entryNeed is the capability one rule entry needs, beyond the basics. It's
// UnclearName for a form that has no meaning on that side of a rule.
func (pl *Planner) entryNeed(e string, side Side) (engine.Capability, bool) {
	switch policy.KindOf(e, pl.hosts()) {
	case policy.User, policy.Group:
		return engine.UsersGroups, true
	case policy.IPSet:
		return engine.IPSets, true
	case policy.Autogroup:
		switch {
		case (e == autogroupSelf || e == "autogroup:internet") && side == AsSource:
			return UnclearName, true
		case e == "autogroup:member" || e == autogroupSelf:
			return engine.AutogroupMember, true
		case e == "autogroup:tagged":
			return engine.AutogroupTagged, true
		case e == "autogroup:shared":
			return engine.AutogroupShared, true
		case e == "autogroup:internet":
			return engine.ExitNodes, true
		case roleOf[e] != "":
			return engine.RoleAutogroups, true
		case e == "autogroup:danger-all" && side == AsSource:
			return engine.Capability("autogroup " + e), true // no row: refused everywhere
		default:
			return UnclearName, true
		}
	case policy.Host:
		if !policy.PlainHost(e) {
			return UnclearName, true
		}
		return pl.addressNeed(pl.hosts()[e])
	case policy.Address:
		return pl.addressNeed(e)
	case policy.Wildcard, policy.Tag:
		return "", false
	default:
		return UnclearName, true
	}
}

// addressNeed: an address outside the tailnet's range is a route's; inside it,
// the engine's lowering says whether it's exact. An IPv6 range needs nothing: it
// opens no IPv4 path, and a path to an IPv6 machine has a need of its own.
func (pl *Planner) addressNeed(a string) (engine.Capability, bool) {
	p, ok := asPrefix(a)
	firstLast := false
	if !ok {
		if lo, _, isRange := strings.Cut(a, "-"); isRange {
			p, firstLast = asPrefix(lo)
		}
	}
	if !ok && !firstLast || strings.Contains(a, "%") || p.Overlaps(mappedV4) && p.Bits() >= mappedV4.Bits() {
		return UnclearName, true
	}
	if p.Overlaps(tailnetV4) || p.Overlaps(tailnetV6) || p.Addr().Is6() && !firstLast {
		return "", false
	}
	return engine.SubnetRoutes, true
}

// side reads one side of a rule against a device, or a machine behind one:
// named when any entry names it, and not named only when every entry surely
// doesn't. In between, why is what the rule does that can't be told, for the
// first such entry.
func (pl *Planner) side(e entries, side Side, device string) reading {
	read, ok := pl.r.reader(device)
	if !ok {
		return notInLab(device)
	}
	return readSide(e, side, device, read)
}

// destination reads a rule's dst against a pair. autogroup:self there is the
// source's own devices, where side, which has one device to go by, takes it for
// every user's.
func (pl *Planner) destination(e entries, p Pair) reading {
	read, ok := pl.r.reader(p.To)
	if !ok {
		return notInLab(p.To)
	}
	return readSide(e, AsDestination, p.To, func(id string, side Side) reading {
		in := read(id, side)
		if id != autogroupSelf || in.Naming != Names {
			return in // a tagged device and a machine are nobody's own
		}
		from, isFrom := pl.t.Device(p.From)
		to, isTo := pl.t.Device(p.To)
		if !isFrom || !isTo {
			return notInLab(p.From)
		}
		return sameUser(from, to)
	})
}

func notInLab(device string) reading {
	return cantTell("could name %s, which isn't a device in lab.yaml", device)
}

// readSide is side and destination, with what reads one entry.
func readSide(e entries, side Side, device string, read func(id string, side Side) reading) reading {
	out := surely(false)
	if e.missing != "" {
		who := map[Side]string{AsSource: "who it's for", AsDestination: "what it's to"}[side]
		out = cantTell("has no %s, or a null one, and Tailscale's docs give that no meaning. Say %s, or remove the rule", e.missing, who)
	}
	for _, id := range e.names {
		switch in := read(id, side); {
		case in.Naming == Names:
			return in
		case in.Naming == MayName && out.Naming == NamesNot:
			out = cantTell("%s", whether(namesAs(id, side), device, in.why))
		}
	}
	return out
}

// unknownForm says why an entry on one side of a rule has no meaning tailsuite
// knows, for the first that hasn't, or "". It refuses a pair that another
// entry surely names too, since nobody knows what the engine makes of it.
func (pl *Planner) unknownForm(e entries, side Side, device string) string {
	read, ok := pl.r.reader(device)
	if !ok {
		return ""
	}
	for _, id := range e.names {
		if c, ok := pl.entryNeed(id, side); !ok || c != UnclearName {
			continue
		}
		if in := read(id, side); in.Naming == MayName {
			return whether(namesAs(id, side), device, in.why)
		}
	}
	return ""
}

// namesAs says that a rule has an entry on one side.
func namesAs(id string, side Side) string {
	return fmt.Sprintf("names %s as %s", quoteOdd(id), map[Side]string{AsSource: "a source", AsDestination: "a destination"}[side])
}

// quoteOdd puts quotes around a name that a sentence would hide the end of.
func quoteOdd(id string) string {
	if id == "" || strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return strconv.Quote(id)
	}
	return id
}

// rangeOverlaps says whether the addresses lo to hi meet a prefix.
func rangeOverlaps(lo, hi netip.Addr, p netip.Prefix) bool {
	first := p.Masked().Addr()
	if lo.BitLen() != first.BitLen() || hi.BitLen() != first.BitLen() {
		return false
	}
	return lo.Compare(lastAddr(p)) <= 0 && first.Compare(hi) <= 0
}

// lastAddr is a prefix's last address.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	for i := range a {
		for b := 0; b < 8; b++ {
			if i*8+b >= p.Bits() {
				a[i] |= 0x80 >> b
			}
		}
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// changeTouches says whether a change could touch a pair. What can't be told
// could. autogroup:self is every user's device here: that only refuses more.
func (pl *Planner) changeTouches(c engine.Change, p Pair) bool {
	could := func(names []string, side Side, device string) bool {
		return pl.side(entries{names: names}, side, device).Naming != NamesNot
	}
	if len(c.Targets) > 0 {
		// A target is neither a source nor a destination: a form that's only
		// read on one side can't be told.
		return slices.ContainsFunc([]string{p.From, p.To}, func(d string) bool {
			return could(c.Targets, AsSource, d) || could(c.Targets, AsDestination, d)
		})
	}
	if len(c.Src) == 0 && len(c.Dst) == 0 {
		return false
	}
	return could(c.Src, AsSource, p.From) && could(c.Dst, AsDestination, p.To)
}
