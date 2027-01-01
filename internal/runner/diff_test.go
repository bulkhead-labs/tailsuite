package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// side is a version of a project whose lab.yaml declares devices, "ci" with
// no listener or "db tcp:5432", and whose run ended with the cells given:
// "laptop>db:5432 open". A cell that isn't proven gets a reason.
func side(devices []string, cells ...string) DiffSide {
	s := DiffSide{Lab: project.Lab{Devices: map[string]project.LabDevice{}}, Run: &Run{Engine: "headscale", Version: "headscale 0", Profile: "default", Matrix: &Matrix{}}}
	for _, d := range devices {
		words := strings.Fields(d)
		var dev project.LabDevice
		for _, w := range words[1:] {
			var l project.Listen
			proto, port, _ := strings.Cut(w, ":")
			l.Proto = proto
			if _, err := fmt.Sscan(port, &l.Port); err != nil {
				panic(err)
			}
			dev.Listen = append(dev.Listen, l)
		}
		s.Lab.Devices[words[0]] = dev
	}
	for _, c := range cells {
		p, state, _ := strings.Cut(c, " ")
		cell := newCell(path(p))
		cell.State = CellState(state)
		if !proven(&cell) {
			cell.Cause, cell.Reason = "synthetic", "because "+state
		}
		s.Run.Matrix.Cells = append(s.Run.Matrix.Cells, cell)
	}
	s.Run.Matrix.count()
	return s
}

func diff(t *testing.T, base, now DiffSide) *Diff {
	t.Helper()
	d, err := NewDiff(base, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func diffText(t *testing.T, d *Diff) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteDiffText(&b, d); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Every pair of states, one that this version doesn't know included. Only two
// proven states compare, and a path one version lacks never opens or closes.
func TestChange(t *testing.T) {
	const none = ""
	states := []CellState{none, CellOpen, CellClosed, CellUnknown, CellRefused, "something-new"}
	want := map[[2]CellState]Change{
		{CellClosed, CellOpen}:   ChangeOpens,
		{CellOpen, CellClosed}:   ChangeCloses,
		{CellOpen, CellOpen}:     ChangeNone,
		{CellClosed, CellClosed}: ChangeNone,
	}
	const p = "laptop>db:5432"
	devices := []string{"laptop", "db tcp:5432"}
	for _, base := range states {
		for _, now := range states {
			if base == none && now == none {
				continue
			}
			w, ok := want[[2]CellState{base, now}]
			switch {
			case ok:
			case base == none:
				w = ChangeOnlyNow
			case now == none:
				w = ChangeOnlyBase
			default:
				w = ChangeNotCompared
			}
			sideOf := func(s CellState) DiffSide {
				if s == none {
					return side(devices)
				}
				return side(devices, p+" "+string(s))
			}
			d := diff(t, sideOf(base), sideOf(now))
			if len(d.Paths) != 1 || d.Paths[0].Change != w {
				t.Errorf("%q to %q: %+v, want %s", base, now, d.Paths, w)
				continue
			}
			sum := map[Change]DiffSummary{ChangeOpens: {Opens: 1}, ChangeCloses: {Closes: 1}, ChangeNone: {Unchanged: 1},
				ChangeNotCompared: {NotCompared: 1}, ChangeOnlyBase: {OnlyBase: 1}, ChangeOnlyNow: {OnlyNow: 1}}[w]
			if d.Summary != sum {
				t.Errorf("%q to %q: summary %+v, want %+v", base, now, d.Summary, sum)
			}
			if got := d.Paths[0]; (got.Base == nil) != (base == none) || (got.Now == nil) != (now == none) ||
				(got.Base != nil && got.Base.State != base) || (got.Now != nil && got.Now.State != now) {
				t.Errorf("%q to %q: the cells are %+v and %+v", base, now, got.Base, got.Now)
			}
			// No text calls a path unchanged unless both were proven.
			if text := diffText(t, d); (w != ChangeNone) && strings.Contains(text, "1 unchanged") || (w == ChangeOpens) != strings.Contains(text, "OPENS") || (w == ChangeCloses) != strings.Contains(text, "CLOSES") {
				t.Errorf("%q to %q reads:\n%s", base, now, text)
			}
		}
	}
	if change(nil, nil) != ChangeNotCompared {
		t.Error("a path nobody has compares")
	}
}

// A run whose paths weren't all checked never makes a diff.
func TestDiffNeedsBothMatrices(t *testing.T) {
	good := func() DiffSide { return side([]string{"laptop", "db tcp:5432"}, "laptop>db:5432 open") }
	for name, c := range map[string]struct {
		spoil func(*DiffSide)
		want  string
	}{
		"no run":             {func(s *DiffSide) { s.Run = nil }, "paths weren't checked"},
		"no matrix":          {func(s *DiffSide) { s.Run.Matrix = nil }, "paths weren't checked"},
		"a skipped matrix":   {func(s *DiffSide) { s.Run.Matrix = skippedMatrix() }, "paths weren't checked ("},
		"an uncounted one":   {func(s *DiffSide) { s.Run.Matrix = &Matrix{} }, "paths weren't checked"},
		"another engine":     {func(s *DiffSide) { s.Run.Engine = "tailscale" }, "may be the engine's doing"},
		"another version":    {func(s *DiffSide) { s.Run.Version = "headscale 1" }, "may be the engine's doing"},
		"a path given twice": {func(s *DiffSide) { s.Run.Matrix.Cells = append(s.Run.Matrix.Cells, s.Run.Matrix.Cells[0]) }, "laptop -> db on TCP 5432 (admin port: Postgres) has two results"},
	} {
		for _, which := range []string{"the base's", "this version's"} {
			base, now := good(), good()
			if which == "the base's" {
				c.spoil(&base)
			} else {
				c.spoil(&now)
			}
			d, err := NewDiff(base, now)
			if d != nil || err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(c.want, "weren't") && !strings.Contains(err.Error(), which) {
				t.Errorf("%s, %s: %+v, %v", which, name, d, err)
			}
		}
	}
}

// cellsOf numbers paths, n of each, from one device to the next ports of
// another.
func cellsOf(port *int, n int, state string) []string {
	var out []string
	for range n {
		*port++
		out = append(out, fmt.Sprintf("a>b:%d %s", *port, state))
	}
	return out
}

// The first line, for every shape of diff.
func TestDiffTitle(t *testing.T) {
	for _, c := range []struct {
		opens, closes, same, not int
		now, base                []string // one-sided states
		want                     string
	}{
		{want: "No path to compare: that takes two devices, and a listen: entry or ssh: true in lab.yaml"},
		{opens: 1, same: 8, want: "1 path opens, 0 close, 8 unchanged"},
		{opens: 1, same: 6, not: 2, want: "1 path opens, 0 close, 6 unchanged, 2 couldn't be compared"},
		{opens: 2, closes: 1, want: "2 paths newly open, 1 closes, 0 unchanged"},
		{closes: 6, same: 3, want: "None of the 9 paths checked opens, 6 close, 3 unchanged"},
		{same: 9, want: "None of the 9 paths checked opens, 0 close, 9 unchanged"},
		{closes: 1, same: 6, not: 2, want: "2 paths couldn't be compared. Of the other 7 checked, none opens, 1 closes, 6 unchanged"},
		{same: 8, not: 1, want: "1 path couldn't be compared. Of the other 8 checked, none opens, 0 close, 8 unchanged"},
		{same: 1, not: 1, want: "1 path couldn't be compared. The other one checked is unchanged"},
		{closes: 1, not: 3, want: "3 paths couldn't be compared. The other one checked closes"},
		{closes: 1, want: "The only path checked closes"},
		{same: 1, want: "The only path checked is unchanged"},
		{closes: 1, same: 1, want: "Neither of the 2 paths checked opens, 1 closes, 1 unchanged"},
		{not: 9, want: "None of the 9 declared paths could be compared"},
		{not: 2, want: "Neither of the 2 declared paths could be compared"},
		{not: 1, want: "The only declared path couldn't be compared"},
		{same: 9, now: []string{"open", "closed", "closed"}, want: "None of the 9 paths checked in both versions opens, 0 close, 9 unchanged. 3 more are declared only in this version (1 open)"},
		{opens: 1, now: []string{"closed"}, want: "1 path opens, 0 close, 0 unchanged. 1 more is declared only in this version (0 open)"},
		{same: 1, base: []string{"open"}, want: "The only path checked in both versions is unchanged. 1 more was declared only in the base (1 open)"},
		{same: 1, now: []string{"open", "UNKNOWN"}, base: []string{"REFUSED", "closed"}, want: "The only path checked in both versions is unchanged. 2 more are declared only in this version (1 open, 1 not proven), and 2 more were declared only in the base (0 open, 1 not proven)"},
		{now: []string{"open"}, base: []string{"open"}, want: "No declared path is in both versions. 1 is declared only in this version (1 open), and 1 was declared only in the base (1 open)"},
		{not: 2, now: []string{"open"}, want: "Neither of the 2 declared paths in both versions could be compared. 1 more is declared only in this version (1 open)"},
		{not: 1, base: []string{"open"}, want: "The only declared path in both versions couldn't be compared. 1 more was declared only in the base (1 open)"},
	} {
		port := 0
		var base, now []string
		pair := func(n int, b, a string) {
			at := port
			base = append(base, cellsOf(&port, n, b)...)
			port = at
			now = append(now, cellsOf(&port, n, a)...)
		}
		pair(c.opens, "closed", "open")
		pair(c.closes, "open", "closed")
		pair(c.same, "open", "open")
		pair(c.not, "UNKNOWN", "open")
		for _, s := range c.now {
			now = append(now, cellsOf(&port, 1, s)...)
		}
		for _, s := range c.base {
			base = append(base, cellsOf(&port, 1, s)...)
		}
		d := diff(t, side(nil, base...), side(nil, now...))
		if d.Title != c.want {
			t.Errorf("%+v:\n %q, want\n %q", c, d.Title, c.want)
		}
		if first, _, _ := strings.Cut(diffText(t, d), "\n"); first != d.Title {
			t.Errorf("the terminal says %q first, and the title is %q", first, d.Title)
		}
	}
}

// changesOf is each path's change, by its name.
func changesOf(d *Diff) map[string]Change {
	out := map[string]Change{}
	for _, p := range d.Paths {
		out[fmt.Sprintf("%s>%s:%d/%s", p.From, p.To, p.Port, p.Protocol)] = p.Change
	}
	return out
}

// Devices and ports that only one version has are reported apart.
func TestDiffOneSided(t *testing.T) {
	two := []string{"laptop", "db tcp:5432"}
	base := side(two, "laptop>db:5432 closed")
	for name, c := range map[string]struct {
		base, now DiffSide
		changes   map[string]Change
		devices   DiffDevices
		ports     DiffPorts
	}{
		"a new device": {base, side([]string{"laptop", "db tcp:5432", "ci"}, "laptop>db:5432 closed", "ci>db:5432 open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeNone, "ci>db:5432/tcp": ChangeOnlyNow},
			DiffDevices{[]string{}, []string{"ci"}}, DiffPorts{[]DiffPort{}, []DiffPort{}}},
		"a port that's newly declared": {base, side([]string{"laptop", "db tcp:5432 tcp:22"}, "laptop>db:5432 closed", "laptop>db:22 open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeNone, "laptop>db:22/tcp": ChangeOnlyNow},
			DiffDevices{[]string{}, []string{}}, DiffPorts{[]DiffPort{}, []DiffPort{{"db", "tcp", 22}}}},
		"a renamed device is one gone and one new": {base, side([]string{"laptop", "database tcp:5432"}, "laptop>database:5432 open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeOnlyBase, "laptop>database:5432/tcp": ChangeOnlyNow},
			DiffDevices{[]string{"db"}, []string{"database"}}, DiffPorts{[]DiffPort{{"db", "tcp", 5432}}, []DiffPort{{"database", "tcp", 5432}}}},
		// The same name, whatever its tags or its user are now.
		"a retagged device": {base, side(two, "laptop>db:5432 open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeOpens},
			DiffDevices{[]string{}, []string{}}, DiffPorts{[]DiffPort{}, []DiffPort{}}},
		"http to tcp is one path": {side([]string{"laptop", "db http:80"}, "laptop>db:80 open"), side([]string{"laptop", "db tcp:80"}, "laptop>db:80 closed"),
			map[string]Change{"laptop>db:80/tcp": ChangeCloses},
			DiffDevices{[]string{}, []string{}}, DiffPorts{[]DiffPort{}, []DiffPort{}}},
		"tcp to udp is two": {base, side([]string{"laptop", "db udp:5432"}, "laptop>db:5432/udp open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeOnlyBase, "laptop>db:5432/udp": ChangeOnlyNow},
			DiffDevices{[]string{}, []string{}}, DiffPorts{[]DiffPort{{"db", "tcp", 5432}}, []DiffPort{{"db", "udp", 5432}}}},
		// Two paths beside each other, so each has its own change.
		"a UDP listener beside a TCP one": {base, side([]string{"laptop", "db tcp:5432 udp:5432"}, "laptop>db:5432 closed", "laptop>db:5432/udp open"),
			map[string]Change{"laptop>db:5432/tcp": ChangeNone, "laptop>db:5432/udp": ChangeOnlyNow},
			DiffDevices{[]string{}, []string{}}, DiffPorts{[]DiffPort{}, []DiffPort{{"db", "udp", 5432}}}},
		"a device with no path": {side([]string{"laptop"}), side([]string{"laptop", "ci"}),
			map[string]Change{}, DiffDevices{[]string{}, []string{"ci"}}, DiffPorts{[]DiffPort{}, []DiffPort{}}},
	} {
		d := diff(t, c.base, c.now)
		if got := changesOf(d); !maps.Equal(got, c.changes) {
			t.Errorf("%s: %v, want %v", name, got, c.changes)
		}
		if !reflect.DeepEqual(d.Devices, c.devices) || !reflect.DeepEqual(d.Ports, c.ports) {
			t.Errorf("%s: devices %+v, ports %+v", name, d.Devices, d.Ports)
		}
		// The other way round, it's the mirror image.
		back := diff(t, c.now, c.base)
		mirror := map[Change]Change{ChangeOpens: ChangeCloses, ChangeCloses: ChangeOpens, ChangeOnlyNow: ChangeOnlyBase, ChangeOnlyBase: ChangeOnlyNow, ChangeNone: ChangeNone}
		for p, ch := range changesOf(back) {
			if ch != mirror[c.changes[p]] {
				t.Errorf("%s, reversed: %s %s, want %s", name, p, ch, mirror[c.changes[p]])
			}
		}
	}
}

// The terminal, whole.
func TestWriteDiffText(t *testing.T) {
	startup := []string{"laptop", "bobs-laptop", "server http:80 tcp:9000", "db tcp:5432"}
	cells := func(changed ...string) []string {
		all := []string{"bobs-laptop>db:5432 closed", "laptop>db:5432 closed", "server>db:5432 open", "bobs-laptop>server:80 open", "db>server:80 closed",
			"laptop>server:80 open", "bobs-laptop>server:9000 closed", "db>server:9000 closed", "laptop>server:9000 closed"}
		for _, c := range changed {
			p, _, _ := strings.Cut(c, " ")
			if i := slices.IndexFunc(all, func(a string) bool { return strings.HasPrefix(a, p+" ") }); i >= 0 {
				all[i] = c
			} else {
				all = append(all, c)
			}
		}
		return all
	}
	base := side(startup, cells()...)
	many, manyNow := []string{"b tcp:1"}, []string{}
	for i := range 10 {
		many, manyNow = append(many, fmt.Sprintf("n%d", i)), append(manyNow, fmt.Sprintf("n%d>b:1 UNKNOWN", i))
	}
	for name, c := range map[string]struct {
		base, now DiffSide
		want      string
	}{
		// The issue's own words.
		"one opens": {base, side(startup, cells("laptop>db:5432 open")...), `1 path opens, 0 close, 8 unchanged
  OPENS   laptop -> db on TCP 5432 (admin port: Postgres)
`},
		"some close, some open": {base, side(startup, cells("db>server:80 open", "laptop>server:80 closed", "bobs-laptop>server:80 closed")...), `1 path opens, 2 close, 6 unchanged
  OPENS   db -> server on TCP 80
  CLOSES  bobs-laptop -> server on TCP 80
  CLOSES  laptop -> server on TCP 80
`},
		"nothing changes": {base, base, "None of the 9 paths checked opens, 0 close, 9 unchanged\n"},
		"not compared": {side(startup, cells("bobs-laptop>db:5432 REFUSED", "bobs-laptop>server:9000 REFUSED", "db>server:80 UNKNOWN")...),
			side(startup, cells("laptop>db:5432 open", "bobs-laptop>db:5432 REFUSED", "bobs-laptop>server:9000 REFUSED")...), `1 path opens, 0 close, 5 unchanged, 3 couldn't be compared
  OPENS   laptop -> db on TCP 5432 (admin port: Postgres)

Paths that couldn't be compared (never counted as unchanged):
  bobs-laptop -> db on TCP 5432 (admin port: Postgres)
  bobs-laptop -> server on TCP 9000
          base: REFUSED: because REFUSED
          now:  REFUSED: because REFUSED
  db -> server on TCP 80
          base: UNKNOWN: because UNKNOWN
          now:  closed
`},
		"a new device": {base, side(append(startup, "ci"), cells("ci>server:80 open", "ci>db:5432 closed", "ci>server:9000 closed")...), `None of the 9 paths checked in both versions opens, 0 close, 9 unchanged. 3 more are declared only in this version (1 open)

Declared only in this version, so there's nothing to compare with (new device: ci):
  open    ci -> server on TCP 80
  closed  ci -> db on TCP 5432 (admin port: Postgres)
  closed  ci -> server on TCP 9000
`},
		"both ways, one not proven": {side([]string{"a", "b tcp:1 tcp:2", "old"}, "a>b:1 open", "a>b:2 closed", "old>b:1 UNKNOWN", "old>b:2 open"),
			side([]string{"a", "b tcp:1 tcp:3"}, "a>b:1 open", "a>b:3 REFUSED"), `The only path checked in both versions is unchanged. 1 more is declared only in this version (0 open, 1 not proven), and 3 more were declared only in the base (1 open, 1 not proven)

Declared only in this version, so there's nothing to compare with (new port: b TCP 3):
  REFUSED a -> b on TCP 3
          because REFUSED

Declared only in the base, so there's nothing to compare with (removed device: old; removed port: b TCP 2):
  open    old -> b on TCP 2
  closed  a -> b on TCP 2
  UNKNOWN old -> b on TCP 1
          because UNKNOWN
`},
		// A rule went from tcp:53 to udp:53. UDP 5432 isn't Postgres, and what
		// couldn't be proven over UDP says nothing about TCP on that port.
		"TCP and UDP on one port": {
			side([]string{"laptop", "dns tcp:53 udp:53", "db tcp:5432 udp:5432"}, "laptop>dns:53 open", "laptop>dns:53/udp closed",
				"laptop>db:5432 closed", "laptop>db:5432/udp closed", "dns>db:5432 closed", "dns>db:5432/udp UNKNOWN"),
			side([]string{"laptop", "dns tcp:53 udp:53", "db tcp:5432 udp:5432 udp:9000"}, "laptop>dns:53 closed", "laptop>dns:53/udp open",
				"laptop>db:5432 closed", "laptop>db:5432/udp UNKNOWN", "dns>db:5432 closed", "dns>db:5432/udp UNKNOWN", "laptop>db:9000/udp open", "dns>db:9000/udp UNKNOWN"),
			`1 path opens, 1 closes, 2 unchanged, 2 couldn't be compared. 2 more are declared only in this version (1 open, 1 not proven)
  OPENS   laptop -> dns on UDP 53
  CLOSES  laptop -> dns on TCP 53

Paths that couldn't be compared (never counted as unchanged):
  dns -> db on UDP 5432
          base: UNKNOWN: because UNKNOWN
          now:  UNKNOWN: because UNKNOWN
  laptop -> db on UDP 5432
          base: closed
          now:  UNKNOWN: because UNKNOWN

Declared only in this version, so there's nothing to compare with (new port: db UDP 9000):
  open    laptop -> db on UDP 9000
  UNKNOWN dns -> db on UDP 9000
          because UNKNOWN
`},
		"no path at all": {side([]string{"a"}), side([]string{"a", "ci"}), `No path to compare: that takes two devices, and a listen: entry or ssh: true in lab.yaml

Declared only in this version, with no path to check (new device: ci)
`},
		"many for one reason": {side(many, manyNow...), side(many, manyNow...), `None of the 10 declared paths could be compared

Paths that couldn't be compared (never counted as unchanged):
  n0 -> b on TCP 1
  n1 -> b on TCP 1
  n2 -> b on TCP 1
  n3 -> b on TCP 1
  n4 -> b on TCP 1
  n5 -> b on TCP 1
  n6 -> b on TCP 1
  n7 -> b on TCP 1
  and 2 more
          base: UNKNOWN: because UNKNOWN
          now:  UNKNOWN: because UNKNOWN
`},
	} {
		if got := diffText(t, diff(t, c.base, c.now)); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, c.want)
		}
	}

	// Every path that opens is printed, however many there are.
	var closed, open []string
	for i := range 30 {
		closed, open = append(closed, fmt.Sprintf("n%d>b:1 closed", i)), append(open, fmt.Sprintf("n%d>b:1 open", i))
	}
	if n := strings.Count(diffText(t, diff(t, side(nil, closed...), side(nil, open...))), "\n  OPENS   "); n != 30 {
		t.Errorf("%d of 30 open paths are printed", n)
	}
}

// The JSON's shape, whole.
func TestDiffJSON(t *testing.T) {
	d := diff(t, side([]string{"laptop", "db tcp:5432"}, "laptop>db:5432 closed"), side([]string{"laptop", "db tcp:5432 udp:53"}, "laptop>db:5432 open", "laptop>db:53/udp UNKNOWN"))
	d.Base = DiffBase{Ref: "origin/main", Commit: strings.Repeat("a1", 20)}
	var b bytes.Buffer
	if err := WriteDiffJSON(&b, d); err != nil {
		t.Fatal(err)
	}
	const want = `{
  "engine": "headscale",
  "version": "headscale 0",
  "profile": "default",
  "base": {"ref": "origin/main", "commit": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"},
  "title": "1 path opens, 0 close, 0 unchanged. 1 more is declared only in this version (0 open, 1 not proven)",
  "summary": {"opens": 1, "closes": 0, "unchanged": 0, "notCompared": 0, "onlyBase": 0, "onlyNow": 1},
  "devices": {"onlyBase": [], "onlyNow": []},
  "ports": {"onlyBase": [], "onlyNow": [{"device": "db", "protocol": "udp", "port": 53}]},
  "paths": [
    {"from": "laptop", "to": "db", "protocol": "udp", "port": 53, "change": "only-now",
     "now": {"from": "laptop", "to": "db", "protocol": "udp", "port": 53, "probe": "udp", "state": "UNKNOWN", "cause": "synthetic", "reason": "because UNKNOWN"}},
    {"from": "laptop", "to": "db", "protocol": "tcp", "port": 5432, "adminPort": "Postgres", "change": "opens",
     "base": {"from": "laptop", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp", "state": "closed"},
     "now": {"from": "laptop", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp", "state": "open"}}
  ],
  "warnings": []
}`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(want)); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := json.Compact(&got, b.Bytes()); err != nil {
		t.Fatal(err)
	}
	if got.String() != compact.String() {
		t.Errorf("JSON:\n%s\nwant\n%s", got.String(), compact.String())
	}
}
