package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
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
	Rules      []Rule   `json:"rules,omitempty"`
	Paths      []Path   `json:"paths"`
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
	// Ports are a grant's; an ACL's are in its Dst, as host:port.
	Ports []string `json:"ports,omitempty"`
	// Proto is an ACL's protocol, as written: empty means TCP and UDP both,
	// "6" is TCP and "17" is UDP. A grant's protocols are in its Ports.
	Proto string `json:"proto,omitempty"`
	// Missing says, per entry, why the map can't draw it, such as an IP
	// set that names no lab device.
	Missing []string `json:"missing,omitempty"`
}

// Device is one lab device.
type Device struct {
	Name string   `json:"name"`
	User string   `json:"user,omitempty"`
	Tags []string `json:"tags,omitempty"`
	OS   string   `json:"os,omitempty"`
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
	for _, d := range p.Tailnet.Devices {
		v.Devices = append(v.Devices, Device{Name: d.Name, User: d.User, Tags: d.Tags, OS: d.OS})
	}
	if p.Tailnet.Policy == nil {
		return v
	}
	r := suite.NewResolver(p.Tailnet)
	paths := map[suite.Pair]*Path{}
	newRule := func(id, ptr string, src, dst, ports []string, proto string) *Rule {
		file, ok := p.Tailnet.Policy.FilePointer(ptr)
		if !ok {
			file = ptr
		}
		return &Rule{ID: id, Pointer: ptr, Comment: p.Tailnet.Policy.Comment(file), Src: src, Dst: dst, Ports: ports, Proto: proto}
	}
	resolve := func(rule *Rule, id string) (suite.Match, bool) {
		m, err := r.Resolve(id)
		if err != nil || len(m.Devices) == 0 {
			if why := id + " names no lab device"; !slices.Contains(rule.Missing, why) {
				rule.Missing = append(rule.Missing, why)
			}
			return suite.Match{}, false
		}
		return m, true
	}
	add := func(rule *Rule, srcs []string, dst string, ports []string) {
		to, ok := resolve(rule, dst)
		if !ok {
			return
		}
		for _, s := range srcs {
			from, ok := resolve(rule, s)
			if !ok {
				continue
			}
			for _, pr := range r.Pairs(from, to) {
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
		}
	}
	pol := p.Tailnet.Policy.Policy
	for i, g := range pol.Grants {
		ports := g.IP
		if len(g.App) > 0 && len(ports) == 0 {
			ports = []string{"app"}
		}
		rule := newRule(fmt.Sprintf("grant %d", i+1), fmt.Sprintf("/grants/%d", i), g.Src, g.Dst, ports, "")
		for _, d := range g.Dst {
			add(rule, g.Src, d, ports)
		}
		v.Rules = append(v.Rules, *rule)
	}
	for i, a := range pol.ACLs {
		if a.Action != "accept" {
			continue
		}
		srcs := append(slices.Clone(a.Src), a.Users...)
		dsts := append(slices.Clone(a.Dst), a.Ports...)
		rule := newRule(fmt.Sprintf("acl %d", i+1), fmt.Sprintf("/acls/%d", i), srcs, dsts, nil, a.Proto)
		// Path ports carry an ACL's protocol the way a grant's do: a bare
		// port means both protocols, "udp:53" only UDP.
		proto := a.Proto
		if name, ok := policy.ProtocolName(a.Proto); ok {
			proto = name
		}
		for _, d := range dsts {
			host, port, ok := cutPort(d)
			if !ok {
				rule.Missing = append(rule.Missing, d+" has no port")
				continue
			}
			if proto != "" {
				port = proto + ":" + port
			}
			add(rule, srcs, host, []string{port})
		}
		v.Rules = append(v.Rules, *rule)
	}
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

// cutPort splits an ACL destination, host:port, at its last colon, so an
// IPv6 address keeps its own.
func cutPort(d string) (host, port string, ok bool) {
	i := strings.LastIndexByte(d, ':')
	if i <= 0 || i == len(d)-1 {
		return "", "", false
	}
	return d[:i], d[i+1:], true
}
