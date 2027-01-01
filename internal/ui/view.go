package ui

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// View is the map drawn before any traffic: the lab's devices, the
// policy's rules, the paths they say exist and the planned suite. None of
// it is proven; the page labels it unverified, and tests' results replace
// it path by path.
type View struct {
	Project    string   `json:"project"`
	PolicyFile string   `json:"policyFile,omitempty"`
	Devices    []Device `json:"devices"`
	// Machines are the hosts of lab.yaml's LANs, each behind a subnet router.
	Machines []Machine `json:"machines,omitempty"`
	// Internet is there when lab.yaml has an exit node, so that there are paths to
	// the internet, which the matrix leaves out (0071).
	Internet *Internet `json:"internet,omitempty"`
	Rules    []Rule    `json:"rules,omitempty"`
	Paths    []Path    `json:"paths"`
	// Reads are what each rule opens, device to device. The page takes every
	// "this rule allows it" from here, and reads no port or protocol itself.
	Reads []Read `json:"reads,omitempty"`
	// Tests is the suite as planned, before any traffic. Problems are why
	// the suite couldn't be planned; the page stays up either way.
	Tests    []suite.Planned `json:"tests,omitempty"`
	Problems []string        `json:"problems,omitempty"`
	// Profiles are the ways to run, from lab.yaml plus the default; one whose
	// engine isn't this lab's is listed but not runnable (decision 0038).
	Profiles []Profile `json:"profiles,omitempty"`
	// CanRun says the server can start runs from the page (Options.Run).
	CanRun bool `json:"canRun,omitempty"`
}

// Profile is one profile the page can pick when running the tests.
type Profile struct {
	Name     string `json:"name"`
	Engine   string `json:"engine"`
	Runnable bool   `json:"runnable"`
}

// Rule is one accept rule of the policy, for the page to say in words.
type Rule struct {
	// ID is the rule's place, counted from 1: "grant 1", "acl 2".
	ID string `json:"id"`
	// Pointer is the same place as the results name it: /grants/0.
	Pointer string `json:"pointer"`
	// Comment is the author's own words, written above the rule.
	Comment string   `json:"comment,omitempty"`
	Src     []string `json:"src"`
	Dst     []string `json:"dst"`
	// Ports are a grant's, as policy.Ports spells them; an ACL's are in its
	// Dst, as host:ports. "app" is an app capability, with no port. An empty
	// list is a grant that opens none, which the page tells from no list.
	Ports []string `json:"ports,omitzero"`
	// Proto is an ACL's protocol, by name: empty means TCP and UDP both. A
	// grant's protocols are in its Ports.
	Proto string `json:"proto,omitempty"`
	// Unread is what in the rule tailsuite can't read, such as proto "TCP".
	// The page then never says what the rule allows. Ports and Proto are as
	// written.
	Unread string `json:"unread,omitempty"`
	// Condition is the field that limits the rule beyond its source,
	// destination and ports, such as srcPosture.
	Condition string `json:"condition,omitempty"`
	// Missing says, per entry, that it names no lab device, such as
	// autogroup:internet without an exit node, so the map can't draw it.
	Missing []string `json:"missing,omitempty"`
	// Unclear are the entries tailsuite can't match to devices for certain,
	// such as an IP set: "which lab devices ipset:office names".
	Unclear []string `json:"unclear,omitempty"`
}

// Device is one lab device.
type Device struct {
	Name string   `json:"name"`
	User string   `json:"user,omitempty"`
	Tags []string `json:"tags,omitempty"`
	OS   string   `json:"os,omitempty"`
}

// Machine is one host of a LAN, which runs no Tailscale.
type Machine struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	LAN  string `json:"lan"`
	// Router is the device between it and the tailnet.
	Router string `json:"router"`
}

// Internet is the internet, as the project has it: behind an exit node. Whether the lab
// has a stand-in there is the engine's to say, and the lab's that's up, so the page
// says nothing of one here.
type Internet struct {
	// Router is the exit node that leads there: see suite.ExitNode.
	Router string `json:"router"`
	// On are the exit nodes that are on, when there's more than one. Nothing then
	// says which of them leads there.
	On []string `json:"on,omitempty"`
}

// Path is one source device reaching one destination, as the policy
// writes it: unverified.
type Path struct {
	From  string   `json:"from"`
	To    string   `json:"to"`
	Ports []string `json:"ports"`
	// Rules are the IDs of the rules that draw it.
	Rules []string `json:"rules"`
}

// Read is what the policy's rules open from one device to another. A rule
// with no Open here opens nothing between them.
type Read struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Opens []Open `json:"opens"`
}

// Open is ports one rule opens between two devices, read by policy.Ports.
type Open struct {
	Rule      string   `json:"rule"`
	Protocols []string `json:"protocols"`
	First     int      `json:"first"`
	Last      int      `json:"last"`
	// Spec is the ports as the path's Ports has them.
	Spec string `json:"spec"`
	// Unsure is why tailsuite can't say the rule opens them, or "" when it
	// does.
	Unsure string `json:"unsure,omitempty"`
}

// Why an Open is unsure.
const (
	UnsureCondition = "condition" // the rule has a Condition
	UnsureNames     = "names"     // it names something that could be one of the devices
	UnsureUnread    = "unread"    // its ports or protocol can't be read, so it could be any
)

// conditionField is the policy field behind a rule's condition.
var conditionField = map[string]string{
	policy.CausePosture:        "srcPosture",
	policy.CauseDefaultPosture: "defaultSrcPosture",
	policy.CauseVia:            "via",
}

// WithSuite fills the planned tests, or the reasons they couldn't be
// planned. It never stops the page: problems are shown beside the map.
func (v *View) WithSuite(planned []suite.Planned, err error) *View {
	if err != nil {
		var le *suite.LoadError
		if errors.As(err, &le) {
			for _, p := range le.Problems {
				v.Problems = append(v.Problems, p.Error())
			}
		} else {
			v.Problems = append(v.Problems, err.Error())
		}
		return v
	}
	v.Tests = planned
	return v
}

// NewView draws the map from a project.
func NewView(p *project.Project) View {
	v := View{Project: filepath.Base(p.Dir), PolicyFile: project.PolicyFile}
	if exit, on := suite.ExitNode(p.Tailnet); exit != "" {
		v.Internet = &Internet{Router: exit}
		if len(on) > 1 {
			v.Internet.On = on
		}
	}
	for _, d := range p.Tailnet.Devices {
		v.Devices = append(v.Devices, Device{Name: d.Name, User: d.User, Tags: d.Tags, OS: d.OS})
	}
	for _, l := range p.Tailnet.LANs {
		for _, m := range l.Machines {
			v.Machines = append(v.Machines, Machine{Name: m.Name, IP: m.IP.String(), LAN: l.Name, Router: l.Router})
		}
	}
	if p.Tailnet.Policy == nil {
		return v
	}
	f := p.Tailnet.Policy
	r := suite.NewResolver(p.Tailnet)
	paths := map[suite.Pair]*Path{}
	reads := map[suite.Pair]*Read{}
	newRule := func(id, ptr string, src, dst []string) *Rule {
		file, ok := f.FilePointer(ptr)
		if !ok {
			file = ptr
		}
		rule := &Rule{ID: id, Pointer: ptr, Comment: f.Comment(file), Src: append([]string{}, src...), Dst: append([]string{}, dst...)}
		cause := f.Condition(ptr)
		rule.Condition = conditionField[cause]
		switch {
		case f.RuleHasNull(ptr) || f.IsNull(ptr+"/srcPosture"):
			rule.Unread = "a null in it"
			rule.Src, rule.Dst = nullsNamed(src), nullsNamed(dst)
		case cause == policy.CauseNull:
			rule.Unread = "the policy's defaultSrcPosture, which is null"
		}
		// A side the file doesn't give is told from an empty list, which is
		// nobody.
		for _, side := range []struct {
			field, older string
			said         *[]string
		}{{"src", "users", &rule.Src}, {"dst", "ports", &rule.Dst}} {
			_, given := f.FilePointer(ptr + "/" + side.field)
			_, older := f.FilePointer(ptr + "/" + side.older)
			switch {
			case given && older: // nobody says which counts, and both engines refuse it
				rule.Unread = cmp.Or(rule.Unread, "its "+side.field+" and its "+side.older+", two spellings of the same list")
			case !given && !older && !f.IsNull(ptr):
				rule.Unread = cmp.Or(rule.Unread, "its "+side.field+", which is missing")
				*side.said = []string{"(none given)"}
			}
		}
		for _, u := range f.Unknown {
			if key, ok := strings.CutPrefix(u.Pointer, file+"/"); ok {
				rule.Unread = fmt.Sprintf("its key %q", key)
				break
			}
		}
		for _, side := range [][]string{rule.Src, rule.Dst} {
			for i, name := range side {
				side[i] = visible(name)
			}
		}
		return rule
	}
	// note says what an entry of a rule names, when that isn't simply some of
	// the lab's devices, or of the machines or the internet behind them.
	note := func(rule *Rule, id string, side suite.Side) {
		if id == "" && rule.Unread != "" {
			return // a null, or nothing given, which the rule's Unread says
		}
		devices, machines, internet := r.Naming(id, side), []suite.Naming(nil), suite.NamesNot
		if side == suite.AsDestination {
			machines, internet = r.NamingMachines(id), r.NamingInternet(id)
		}
		id = visible(id)
		list, why := &rule.Missing, id+" names no lab device"
		switch mayD, mayM := slices.Contains(devices, suite.MayName), slices.Contains(machines, suite.MayName); {
		case mayD && mayM:
			list, why = &rule.Unclear, "which lab devices "+id+" names, and which machines behind them"
		case mayD:
			list, why = &rule.Unclear, "which lab devices "+id+" names"
		case mayM:
			list, why = &rule.Unclear, "which machines behind a router "+id+" names"
		case slices.Contains(devices, suite.Names), slices.Contains(machines, suite.Names), internet == suite.Names:
			return
		case internet == suite.MayName:
			list, why = &rule.Unclear, "whether "+id+" names the internet"
		}
		if !slices.Contains(*list, why) {
			*list = append(*list, why)
		}
	}
	open := func(rule *Rule, pr suite.Pair, ports []policy.Ports, unsure string) {
		read := reads[pr]
		if read == nil {
			read = &Read{From: pr.From, To: pr.To}
		}
		for _, p := range ports {
			o := Open{Rule: rule.ID, Protocols: p.Protocols, First: p.First, Last: p.Last, Spec: p.Spec, Unsure: unsure}
			if !slices.ContainsFunc(read.Opens, func(x Open) bool {
				return x.Rule == o.Rule && x.Spec == o.Spec && x.Unsure == o.Unsure
			}) {
				read.Opens = append(read.Opens, o)
			}
			reads[pr] = read
		}
	}
	draw := func(rule *Rule, pr suite.Pair, ports []string) {
		path := paths[pr]
		if path == nil {
			path = &Path{From: pr.From, To: pr.To}
			paths[pr] = path
		}
		for _, port := range ports {
			if !slices.Contains(path.Ports, port) {
				path.Ports = append(path.Ports, port)
			}
		}
		if !slices.Contains(path.Rules, rule.ID) {
			path.Rules = append(path.Rules, rule.ID)
		}
	}
	// add takes in one destination of a rule: the ports it opens there, and
	// the specs to draw. A rule that can't be read draws nothing, and could
	// open anything.
	add := func(rule *Rule, srcs []string, dst string, ports []policy.Ports, specs []string) {
		unsure := ""
		if rule.Condition != "" {
			unsure = UnsureCondition
		}
		if rule.Unread != "" {
			ports = []policy.Ports{{Last: 65535}}
		}
		note(rule, dst, suite.AsDestination)
		for _, src := range srcs {
			note(rule, src, suite.AsSource)
			for _, j := range slices.Concat(r.Joins(src, dst), r.JoinsMachines(src, dst), r.JoinsInternet(src, dst)) {
				switch {
				case rule.Unread != "":
					open(rule, j.Pair, ports, UnsureUnread)
				case !j.Sure:
					open(rule, j.Pair, ports, UnsureNames)
				default:
					open(rule, j.Pair, ports, unsure)
					draw(rule, j.Pair, specs)
				}
			}
		}
	}
	for i, g := range f.Policy.Grants {
		at := fmt.Sprintf("/grants/%d", i)
		srcs := orUnnamed(f, g.Src, nil, at, at+"/src")
		dsts := orUnnamed(f, g.Dst, nil, at, at+"/dst")
		rule := newRule(fmt.Sprintf("grant %d", i+1), at, srcs, dsts)
		var ports []policy.Ports
		specs := []string{}
		for _, e := range g.IP {
			ps, ok := policy.GrantPorts(e)
			if !ok {
				rule.Unread = cmp.Or(rule.Unread, strconv.Quote(e))
				break
			}
			ports, specs = append(ports, ps), append(specs, ps.Spec)
		}
		if len(g.App) > 0 && len(g.IP) == 0 {
			specs = []string{"app"}
		}
		if g.IP == nil && len(g.App) == 0 {
			rule.Unread = cmp.Or(rule.Unread, "its ip, which is missing")
		}
		rule.Ports = specs
		if rule.Unread != "" {
			rule.Ports = g.IP
		}
		for _, d := range dsts {
			add(rule, srcs, d, ports, specs)
		}
		v.Rules = append(v.Rules, *rule)
	}
	for i, a := range f.Policy.ACLs {
		at := fmt.Sprintf("/acls/%d", i)
		srcs := orUnnamed(f, a.Src, a.Users, at, at+"/src", at+"/users")
		dsts := orUnnamed(f, a.Dst, a.Ports, at, at+"/dst", at+"/ports")
		rule := newRule(fmt.Sprintf("acl %d", i+1), at, srcs, dsts)
		// Tailscale's docs give an ACL no action but accept (0063).
		if a.Action != "accept" {
			unread := fmt.Sprintf("its action %q", a.Action)
			if _, given := f.FilePointer(at + "/action"); !given {
				unread = "its action, which is missing"
			}
			rule.Unread = cmp.Or(rule.Unread, unread)
		}
		protocol, known := f.ACLProtocol(i)
		if rule.Proto = protocol; !known {
			rule.Proto = a.Proto
			rule.Unread = cmp.Or(rule.Unread, fmt.Sprintf("its proto %q", a.Proto))
		}
		// One entry that can't be read is enough to not say what the rule
		// allows, so every entry is read before any is drawn.
		ports := make([][]policy.Ports, len(dsts))
		for j, d := range dsts {
			_, spec := policy.CutPorts(d)
			ps, ok := policy.ACLPorts(protocol, spec)
			if !ok && rule.Unread == "" {
				rule.Unread = "the port in " + strconv.Quote(d)
			}
			ports[j] = ps
		}
		for j, d := range dsts {
			host, _ := policy.CutPorts(d)
			var specs []string
			for _, ps := range ports[j] {
				specs = append(specs, ps.Spec)
			}
			add(rule, srcs, host, ports[j], specs)
		}
		v.Rules = append(v.Rules, *rule)
	}
	for _, read := range reads {
		v.Reads = append(v.Reads, *read)
	}
	slices.SortFunc(v.Reads, func(a, b Read) int {
		return cmp.Or(strings.Compare(a.From, b.From), strings.Compare(a.To, b.To))
	})
	for _, path := range paths {
		slices.Sort(path.Ports)
		v.Paths = append(v.Paths, *path)
	}
	slices.SortFunc(v.Paths, func(a, b Path) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})
	return v
}

// orUnnamed is a rule's sources or destinations, in both spellings, with one
// more when the rule gives none, or a place they're written is null: "", as a
// null in a list already reads. Nobody can say who that names, so it could be
// any device.
func orUnnamed(f *policy.File, names, older []string, at ...string) []string {
	all := slices.Concat(names, older)
	if names == nil && older == nil || slices.ContainsFunc(at, f.IsNull) {
		return append(all, "")
	}
	return all
}

// visible is a name as the page shows it: in quotes when it's blank, which
// would leave a hole in the sentence.
func visible(name string) string {
	if strings.TrimSpace(name) == "" {
		return strconv.Quote(name)
	}
	return name
}

// nullsNamed is a list with its nulls as the file spells them.
func nullsNamed(names []string) []string {
	out := append([]string{}, names...)
	for i, n := range out {
		if n == "" {
			out[i] = "null"
		}
	}
	return out
}
