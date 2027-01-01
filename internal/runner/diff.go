package runner

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Change is what a path did between two versions of a project (decision
// 0051).
type Change string

// The changes. The first three, and the two about a check, compare two proven states.
const (
	// ChangeOpens: proven closed in the base, and proven open now.
	ChangeOpens Change = "opens"
	// ChangeCloses: proven open in the base, and proven closed now.
	ChangeCloses Change = "closes"
	// ChangeNone: proven open in both, or proven closed in both.
	ChangeNone Change = "unchanged"
	// ChangeNotCompared: both versions have the path, and one of them, or
	// both, couldn't prove it either way.
	ChangeNotCompared Change = "not-compared"
	// ChangeOnlyBase and ChangeOnlyNow: one version doesn't have the path,
	// for want of a device or of what listens there. Nobody checked it there,
	// so it neither opens nor closes.
	ChangeOnlyBase Change = "only-base"
	ChangeOnlyNow  Change = "only-now"
	// ChangeCheckDropped and ChangeCheckAdded: an SSH login with a way in in both
	// versions, which one of them holds up with a check (0075). No path has them.
	ChangeCheckDropped Change = "check-dropped"
	ChangeCheckAdded   Change = "check-added"
)

// DiffSide is one version of the project: what lab.yaml declares, and the
// finished run of it. There's no policy: a diff never reads one.
type DiffSide struct {
	Lab project.Lab
	Run *Run
}

// Diff is what a change to a project opens and closes: the proven matrices
// (0048) of two versions of it, compared path by path, and their SSH logins
// (0074), login by login. Only a path that lab.yaml declares is in it: nobody
// checked any other.
type Diff struct {
	Engine  string   `json:"engine"`
	Version string   `json:"version"`
	Profile string   `json:"profile"`
	Base    DiffBase `json:"base"`
	// Title is Summary as a sentence, about paths alone. The terminal's first line is
	// the same.
	Title   string      `json:"title"`
	Summary DiffSummary `json:"summary"`
	// Devices and Ports are what only one version's lab.yaml has, with or
	// without a path to compare.
	Devices DiffDevices `json:"devices"`
	Ports   DiffPorts   `json:"ports"`
	// Paths is every path either version declares, sorted as the matrix is.
	Paths []DiffPath `json:"paths"`
	// Logins are the SSH logins, which are never counted as paths. It's nil when
	// neither version has an SSH server or an ssh rule.
	Logins   *LoginDiff `json:"logins,omitempty"`
	Warnings []string   `json:"warnings"`
}

// DiffBase is the commit compared with.
type DiffBase struct {
	Ref    string `json:"ref"`
	Commit string `json:"commit"`
}

// DiffSummary counts the paths by what they did, and is most of a LoginDiffSummary.
type DiffSummary struct {
	Opens       int `json:"opens"`
	Closes      int `json:"closes"`
	Unchanged   int `json:"unchanged"`
	NotCompared int `json:"notCompared"`
	OnlyBase    int `json:"onlyBase"`
	OnlyNow     int `json:"onlyNow"`
}

func (s *DiffSummary) count(c Change) {
	switch c {
	case ChangeOpens:
		s.Opens++
	case ChangeCloses:
		s.Closes++
	case ChangeNone:
		s.Unchanged++
	case ChangeOnlyBase:
		s.OnlyBase++
	case ChangeOnlyNow:
		s.OnlyNow++
	default:
		s.NotCompared++
	}
}

// DiffDevices are the devices only one version has, by name.
type DiffDevices struct {
	OnlyBase []string `json:"onlyBase"`
	OnlyNow  []string `json:"onlyNow"`
}

// DiffPorts are the declared ports only one version has, those of a device
// it alone has included.
type DiffPorts struct {
	OnlyBase []DiffPort `json:"onlyBase"`
	OnlyNow  []DiffPort `json:"onlyNow"`
}

// DiffPort is one declared port, by what a rule allows: a listen: entry, or a
// device's SSH server.
type DiffPort struct {
	Device   string `json:"device"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// DiffPath is one path, and what it did. From, To, Protocol and Port are its
// key, so a listener that turns from http to tcp keeps its path.
type DiffPath struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	// AdminPort names the service, on an admin port (0050).
	AdminPort string `json:"adminPort,omitempty"`
	// Change is the only verdict.
	Change Change `json:"change"`
	// Base and Now are the matrices' own cells, evidence included. A version
	// without the path has none.
	Base *CellResult `json:"base,omitempty"`
	Now  *CellResult `json:"now,omitempty"`
}

// NewDiff compares the matrices of two finished runs. A run that has none, or
// left it out, has nothing to compare, which is an error: it must never read
// as no change. So is one whose SSH logins aren't all there, and a pair of runs on
// different engines, whose differences could be the engines'.
func NewDiff(base, now DiffSide) (*Diff, error) {
	for _, s := range []struct {
		name string
		run  *Run
	}{{"the base's", base.Run}, {"this version's", now.Run}} {
		switch {
		case s.run == nil || s.run.Matrix == nil || s.run.Matrix.Summary == nil && s.run.Matrix.Skipped == "":
			return nil, fmt.Errorf("%s paths weren't checked, so there's nothing to compare", s.name)
		case s.run.Matrix.Skipped != "":
			return nil, fmt.Errorf("%s paths weren't checked (%s), so there's nothing to compare", s.name, s.run.Matrix.Skipped)
		}
	}
	if base.Run.Engine != now.Run.Engine || base.Run.Version != now.Run.Version {
		return nil, fmt.Errorf("the base ran on %s and this version on %s, so what differs may be the engine's doing", base.Run.Version, now.Run.Version)
	}
	d := &Diff{Engine: now.Run.Engine, Version: now.Run.Version, Profile: now.Run.Profile, Paths: []DiffPath{}, Warnings: []string{}}

	paths := map[DiffPath]*DiffPath{} // by the key alone
	add := func(m *Matrix, side func(*DiffPath) **CellResult) error {
		for i := range m.Cells {
			c := &m.Cells[i]
			key := DiffPath{From: c.From, To: c.To, Protocol: c.Protocol, Port: c.Port}
			p := paths[key]
			if p == nil {
				p = &key
				p.AdminPort, _ = suite.AdminPort(c.Protocol, c.Port)
				paths[DiffPath{From: c.From, To: c.To, Protocol: c.Protocol, Port: c.Port}] = p
			}
			cell := side(p)
			if *cell != nil {
				return fmt.Errorf("%s has two results", p.name())
			}
			*cell = c
		}
		return nil
	}
	if err := errors.Join(
		add(base.Run.Matrix, func(p *DiffPath) **CellResult { return &p.Base }),
		add(now.Run.Matrix, func(p *DiffPath) **CellResult { return &p.Now }),
	); err != nil {
		return nil, err
	}
	for _, p := range paths {
		p.Change = change(p.Base, p.Now)
		d.Paths = append(d.Paths, *p)
		d.Summary.count(p.Change)
	}
	slices.SortFunc(d.Paths, func(a, b DiffPath) int {
		return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.From, b.From))
	})

	d.Devices = DiffDevices{OnlyBase: devicesOnlyIn(base.Lab, now.Lab), OnlyNow: devicesOnlyIn(now.Lab, base.Lab)}
	d.Ports = DiffPorts{OnlyBase: portsOnlyIn(base.Lab, now.Lab), OnlyNow: portsOnlyIn(now.Lab, base.Lab)}
	if len(base.Lab.LANs)+len(now.Lab.LANs) > 0 {
		d.Warnings = append(d.Warnings, lansNotCompared)
	}
	if len(base.Lab.ExitNodes())+len(now.Lab.ExitNodes()) > 0 {
		d.Warnings = append(d.Warnings, exitsNotCompared)
	}
	d.Title = d.title()
	var err error
	if d.Logins, err = diffLogins(base, now); err != nil {
		return nil, err
	}
	return d, nil
}

// proven says whether a cell shows what the policy does. Any other state,
// one this version has never heard of included, shows nothing (0001).
func proven(c *CellResult) bool { return c.State == CellOpen || c.State == CellClosed }

// change says what a path did.
func change(base, now *CellResult) Change {
	return changeOf(base, now, proven, func(c *CellResult) bool { return c.State == CellOpen })
}

// changeOf is the one place that says what a path or an SSH login did, from whether
// each version's result is proven, and whether it's open.
func changeOf[T any](base, now *T, proven, open func(*T) bool) Change {
	switch {
	case base == nil && now == nil:
		return ChangeNotCompared
	case base == nil:
		return ChangeOnlyNow
	case now == nil:
		return ChangeOnlyBase
	case !proven(base) || !proven(now):
		return ChangeNotCompared
	case open(base) == open(now):
		return ChangeNone
	case open(now):
		return ChangeOpens
	}
	return ChangeCloses
}

func devicesOnlyIn(a, b project.Lab) []string {
	out := []string{}
	for name := range a.Devices {
		if _, ok := b.Devices[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func portsOnlyIn(a, b project.Lab) []DiffPort {
	in := func(lab project.Lab) map[DiffPort]bool {
		out := map[DiffPort]bool{}
		for name, d := range lab.Devices {
			for _, l := range d.Listeners() {
				out[DiffPort{Device: name, Protocol: l.Transport(), Port: l.Port}] = true
			}
		}
		return out
	}
	out, other := []DiffPort{}, in(b)
	for p := range in(a) {
		if !other[p] {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b DiffPort) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol))
	})
	return out
}

// WriteDiffJSON writes the diff as JSON.
func WriteDiffJSON(w io.Writer, d *Diff) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// title is the first line.
func (d *Diff) title() string {
	s, between := d.Summary, between(d.beyond())
	if s == (DiffSummary{}) {
		if between != "" {
			return "No path between devices to compare: that takes two devices, and one with a listen: entry or ssh: true in lab.yaml"
		}
		return "No path to compare: that takes two devices, and a listen: entry or ssh: true in lab.yaml"
	}
	return s.title(diffWords{one: "path", many: "paths", declared: "declared ", between: between, oneSided: d.oneSided})
}

// diffWords are what a title calls the things it counts.
type diffWords struct {
	one, many string
	// declared goes before them, and before "only in this version", where they're
	// all those of lab.yaml, and between after them.
	declared, between string
	// oneSided says what came of those that one version alone has.
	oneSided func(Change) string
	// dropped and added count the SSH logins that lose or gain a check. They're
	// compared, and are in none of DiffSummary's own counts.
	dropped, added int
}

// title is a summary as a sentence. It leads with what isn't known when nothing
// opens, so it can't be read as nothing having opened, and it never says "0
// paths open", which would read as nothing being open. Nor does it say "no
// path opens": a change can open a port that lab.yaml doesn't declare, and
// nobody checked that one. So those forms count what was checked.
func (s DiffSummary) title(w diffWords) string {
	compared := s.Opens + s.Closes + s.Unchanged + w.dropped + w.added
	both, one := compared+s.NotCompared, s.OnlyBase+s.OnlyNow
	rest := fmt.Sprintf("%d %s, ", s.Closes, plural(s.Closes, "closes", "close"))
	if w.dropped > 0 {
		rest += fmt.Sprintf("%d %s, ", w.dropped, plural(w.dropped, "loses its check", "lose their check"))
	}
	if w.added > 0 {
		rest += fmt.Sprintf("%d %s, ", w.added, plural(w.added, "gains a check", "gain a check"))
	}
	rest += fmt.Sprintf("%d unchanged", s.Unchanged)
	// What the only one compared did, when it didn't open.
	sole := "is unchanged"
	switch {
	case s.Closes > 0:
		sole = "closes"
	case w.dropped > 0:
		sole = "loses its check"
	case w.added > 0:
		sole = "gains a check"
	}
	t := ""
	switch {
	case both == 0:
		t = "No " + w.declared + w.one + w.between + " is in both versions"
	case compared == 0 && both == 1:
		t = "The only " + w.declared + w.one + w.between + inBoth(one) + " couldn't be compared"
	case compared == 0:
		t = noneOf(both) + " " + w.declared + w.many + w.between + inBoth(one) + " could be compared"
	case s.Opens == 0 && s.NotCompared > 0:
		t = fmt.Sprintf("%d %s%s couldn't be compared. ", s.NotCompared, plural(s.NotCompared, w.one, w.many), w.between)
		if compared == 1 {
			t += "The other one checked " + sole
		} else {
			t += fmt.Sprintf("Of the other %d checked, none opens, %s", compared, rest)
		}
	case s.Opens == 0 && compared == 1:
		t = "The only " + w.one + " checked" + w.between + inBoth(one) + " " + sole
	case s.Opens == 0:
		t = noneOf(compared) + " " + w.many + " checked" + w.between + inBoth(one) + " opens, " + rest
	default:
		t = fmt.Sprintf("%d %s%s %s, %s", s.Opens, plural(s.Opens, w.one, w.many), w.between, plural(s.Opens, "opens", "newly open"), rest)
		if s.NotCompared > 0 {
			t += fmt.Sprintf(", %d couldn't be compared", s.NotCompared)
		}
	}
	var only []string
	if s.OnlyNow > 0 {
		only = append(only, fmt.Sprintf("%d%s %s %sonly in this version (%s)", s.OnlyNow, more(both), are(s.OnlyNow), w.declared, w.oneSided(ChangeOnlyNow)))
	}
	if s.OnlyBase > 0 {
		only = append(only, fmt.Sprintf("%d%s %s %sonly in the base (%s)", s.OnlyBase, more(both), were(s.OnlyBase), w.declared, w.oneSided(ChangeOnlyBase)))
	}
	if len(only) > 0 {
		t += ". " + strings.Join(only, ", and ")
	}
	return t
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func inBoth(oneSided int) string {
	if oneSided > 0 {
		return " in both versions"
	}
	return ""
}

func more(both int) string {
	if both > 0 {
		return " more"
	}
	return ""
}

// oneSided counts the open paths that only one version has, and says how many
// weren't proven, so that none of those can pass for closed.
func (d *Diff) oneSided(c Change) string {
	open, unproven := 0, 0
	for _, p := range d.Paths {
		if p.Change != c {
			continue
		}
		switch cell := p.only(); {
		case !proven(cell):
			unproven++
		case cell.State == CellOpen:
			open++
		}
	}
	out := fmt.Sprintf("%d open", open)
	if unproven > 0 {
		out += fmt.Sprintf(", %d not proven", unproven)
	}
	return out
}

// only is the cell of a path that one version has.
func (p DiffPath) only() *CellResult {
	if p.Now != nil {
		return p.Now
	}
	return p.Base
}

// name says a path as a person would: laptop -> db on TCP 5432 (admin port:
// Postgres).
func (p DiffPath) name() string {
	s := fmt.Sprintf("%s -> %s on %s %d", OneLine(p.From), OneLine(p.To), OneLine(strings.ToUpper(p.Protocol)), p.Port)
	if p.AdminPort != "" {
		s += " (admin port: " + p.AdminPort + ")"
	}
	return s
}

// said is a cell's state, and why when it isn't proven.
func said(c *CellResult) string {
	if c.Reason == "" {
		return string(c.State)
	}
	return string(c.State) + ": " + OneLine(c.Reason)
}

// WriteDiffText writes the diff for a person: the title, and every path that
// opens or closes, then the same of the SSH logins. Then, apart, the paths and the
// logins that couldn't be compared, by reason, and those that only one version has.
// As in WriteText, a project's own words are each kept to one printable line.
func WriteDiffText(w io.Writer, d *Diff) error {
	var b strings.Builder
	for _, l := range d.lines() {
		b.WriteString(l.text + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// lines is WriteDiffText's text. A page too long to show it all keeps the titles
// first, then what opens, the paths and the logins in turn.
func (d *Diff) lines() []pageLine {
	out := []pageLine{{OneLine(d.Title), 0}}
	out = append(out, changeLines(d.Paths, func(p DiffPath) Change { return p.Change })...)
	if d.Logins != nil {
		out = append(out, d.Logins.lines()...)
	}

	var b strings.Builder
	of := func(c Change) []DiffPath {
		return slices.DeleteFunc(slices.Clone(d.Paths), func(p DiffPath) bool { return p.Change != c })
	}
	if paths := of(ChangeNotCompared); len(paths) > 0 {
		b.WriteString("\nPaths that couldn't be compared (never counted as unchanged):\n")
		writeNotCompared(&b, paths, func(p DiffPath) (base, now string) { return said(p.Base), said(p.Now) })
	}
	d.writeOnly(&b, of(ChangeOnlyNow), "Declared only in this version", "new", d.Devices.OnlyNow, d.Ports.OnlyNow)
	d.writeOnly(&b, of(ChangeOnlyBase), "Declared only in the base", "removed", d.Devices.OnlyBase, d.Ports.OnlyBase)
	if d.Logins != nil {
		d.Logins.writeRest(&b)
	}
	if b.Len() > 0 {
		out = append(out, plainLines(b.String())...)
	}
	return out
}

// hasName is a path or a login, with its name for a person.
type hasName interface{ name() string }

// changeLines has a line for each that opens, for each that loses its check, for each
// that closes and for each that gains a check, however many there are. A page that's cut
// keeps the first two kinds, which let more in.
func changeLines[T hasName](all []T, did func(T) Change) []pageLine {
	var out []pageLine
	kept := 0
	for _, kind := range []struct {
		change Change
		lead   string
		keep   bool
	}{{ChangeOpens, "  OPENS   ", true}, {ChangeCheckDropped, "  CHECK DROPPED  ", true}, {ChangeCloses, "  CLOSES  ", false}, {ChangeCheckAdded, "  CHECK ADDED  ", false}} {
		for _, p := range all {
			if did(p) != kind.change {
				continue
			}
			rank := rankRest
			if kind.keep {
				kept++
				rank = kept
			}
			out = append(out, pageLine{kind.lead + p.name(), rank})
		}
	}
	return out
}

// writeNotCompared writes those that couldn't be compared, by what each version said.
func writeNotCompared[T hasName](b *strings.Builder, all []T, says func(T) (base, now string)) {
	for _, g := range grouped(all, func(p T) string {
		base, now := says(p)
		return "          base: " + base + "\n          now:  " + now + "\n"
	}) {
		capped(b, g.paths, "  ")
		b.WriteString(g.why)
	}
}

// writeOnly writes the paths that one version alone has, open ones first, and
// the devices and ports that make them so. A port of such a device goes
// without saying.
func (d *Diff) writeOnly(b *strings.Builder, paths []DiffPath, where, what string, devices []string, ports []DiffPort) {
	var on []string
	for _, p := range ports {
		if !slices.Contains(devices, p.Device) {
			on = append(on, fmt.Sprintf("%s %s %d", p.Device, strings.ToUpper(p.Protocol), p.Port))
		}
	}
	var why []string
	if len(devices) > 0 {
		why = append(why, what+" "+plural(len(devices), "device", "devices")+": "+listed(devices))
	}
	if len(on) > 0 {
		why = append(why, what+" "+plural(len(on), "port", "ports")+": "+listed(on))
	}
	because := ""
	if len(why) > 0 {
		because = " (" + strings.Join(why, "; ") + ")"
	}
	if len(paths) == 0 {
		if because != "" {
			b.WriteString("\n" + where + ", with no path to check" + because + "\n")
		}
		return
	}
	b.WriteString("\n" + where + ", so there's nothing to compare with" + because + ":\n")
	groups := grouped(paths, func(p DiffPath) string { return said(p.only()) })
	rank := map[CellState]int{CellOpen: -2, CellClosed: -1}
	slices.SortStableFunc(groups, func(x, y group[DiffPath]) int {
		return cmp.Compare(rank[x.paths[0].only().State], rank[y.paths[0].only().State])
	})
	for _, g := range groups {
		c := g.paths[0].only()
		capped(b, g.paths, fmt.Sprintf("  %-7s ", c.State))
		if c.Reason != "" {
			b.WriteString("          " + OneLine(c.Reason) + "\n")
		}
	}
}

// group is the paths, or the logins, that share a reason.
type group[T any] struct {
	why   string
	paths []T
}

// grouped puts those that share a reason together, in the order each
// reason is first met.
func grouped[T any](paths []T, why func(T) string) []group[T] {
	var out []group[T]
	at := map[string]int{}
	for _, p := range paths {
		w := why(p)
		i, ok := at[w]
		if !ok {
			i = len(out)
			at[w], out = i, append(out, group[T]{why: w})
		}
		out[i].paths = append(out[i].paths, p)
	}
	return out
}

// capped writes a line for each, up to maxNames of them. The JSON has
// them all.
func capped[T hasName](b *strings.Builder, paths []T, lead string) {
	for _, p := range paths[:min(len(paths), maxNames)] {
		b.WriteString(lead + p.name() + "\n")
	}
	if n := len(paths) - maxNames; n > 0 {
		fmt.Fprintf(b, "%*s and %d more\n", len(lead)-1, "", n)
	}
}
