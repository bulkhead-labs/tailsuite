package runner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Headline is the first thing a run says: how many paths are open, whether
// any reaches an admin port, and whether the policy is allow-all (decision
// 0050). The terminal, the JSON and the page all show these sentences as
// they're written here, so they can't disagree.
//
// Title and Detail come from traffic: they count the matrix's cells, and
// nothing else. Logins counts the SSH logins, which are never paths (0074). Policy
// comes from the policy file.
type Headline struct {
	Title string `json:"title"`
	// Detail is empty when no path was counted.
	Detail string `json:"detail,omitempty"`
	// Logins is empty when the run has nothing to say of SSH logins.
	Logins string `json:"logins,omitempty"`
	Policy string `json:"policy"`
	// Leads says these lines go before the tests: paths were counted, and
	// no test failed. A failed test always goes first.
	Leads bool `json:"leads"`
	// AdminPorts are the declared admin ports, by number, with their paths.
	AdminPorts []AdminPortPaths `json:"adminPorts,omitempty"`
	AllowAll   policy.AllowAll  `json:"allowAll"`
}

// AdminPortPaths counts the paths to one admin port.
type AdminPortPaths struct {
	Port     int    `json:"port"`
	Name     string `json:"name"`
	Open     int    `json:"open"`
	Closed   int    `json:"closed"`
	Unproven int    `json:"unproven"`
}

// Causes the runner adds to policy.AllowAll's.
const (
	// causeTofu: tofu/ isn't tailsuite's module alone. It has more in it, or
	// tailsuite.tf is missing or edited; the run's own reasons say which.
	causeTofu = "tofu"
	// causeClosedPath: the file reads as allow-all, and yet the lab proved a
	// path closed.
	causeClosedPath = "closed-path"
)

// NewHeadline says what a finished matrix shows and how its policy reads.
// It's nil when there's no matrix. failed says whether a test failed.
//
// A cell that's neither open nor closed couldn't be proven, whatever its
// state is called. It's counted apart, never as closed, and with even one
// of them no sentence says "all", or "the only open path" (0001).
func NewHeadline(m *Matrix, reading policy.AllowAll, failed bool) *Headline {
	if m == nil {
		return nil
	}
	var paths tally
	devices := map[string]bool{}
	byPort := map[int]*AdminPortPaths{}
	h := &Headline{}
	for _, c := range m.Cells {
		paths.add(c.State)
		devices[c.From], devices[c.To] = true, true
		name, ok := suite.AdminPort(c.Protocol, c.Port)
		if !ok {
			continue
		}
		p := byPort[c.Port]
		if p == nil {
			p = &AdminPortPaths{Port: c.Port, Name: name}
			byPort[c.Port] = p
		}
		var one tally
		one.add(c.State)
		p.Open, p.Closed, p.Unproven = p.Open+one.open, p.Closed+one.closed, p.Unproven+one.unproven
	}
	for _, p := range byPort {
		h.AdminPorts = append(h.AdminPorts, *p)
	}
	slices.SortFunc(h.AdminPorts, func(a, b AdminPortPaths) int { return a.Port - b.Port })

	switch {
	case m.Skipped != "":
		h.Title = "Open paths weren't checked in this run (" + m.Skipped + ")."
	case paths.total() == 0:
		h.Title = "No path to check: that takes two devices, and a listen: entry or ssh: true in lab.yaml."
		if m.beyond {
			h.Title = "No path between devices to check: that takes two devices, and one with a listen: entry or ssh: true in lab.yaml."
		}
	default:
		h.Title = paths.title(between(m.beyond))
		h.Detail = fmt.Sprintf("%d devices. %s", len(devices), adminSentence(paths, h.AdminPorts, between(m.beyond)))
		h.Leads = !failed
	}

	switch {
	case reading.State == "":
		reading = policy.AllowAll{State: policy.AllowAllUnclear, Cause: policy.CauseNoPolicy}
	case reading.State == policy.AllowAllFound && paths.closed > 0:
		// Traffic can only withhold the claim, never make it.
		reading.State, reading.Cause = policy.AllowAllUnclear, causeClosedPath
	}
	h.AllowAll, h.Policy = reading, policySentence(reading, paths.closed)
	return h
}

// lines are the headline's sentences, for the terminal.
func (h *Headline) lines() string {
	out := OneLine(h.Title) + "\n"
	if h.Detail != "" {
		out += OneLine(h.Detail) + "\n"
	}
	if h.Logins != "" {
		out += OneLine(h.Logins) + "\n"
	}
	return out + OneLine(h.Policy) + "\n"
}

// tally counts paths by what was proven of them.
type tally struct{ open, closed, unproven int }

func (t *tally) add(s CellState) {
	switch s {
	case CellOpen:
		t.open++
	case CellClosed:
		t.closed++
	default:
		t.unproven++
	}
}

func (t tally) total() int { return t.open + t.closed + t.unproven }

// title is the count of the paths. between narrows which: see the function of
// that name.
func (t tally) title(between string) string {
	n := t.total()
	if t.unproven == 0 {
		switch {
		case n == 1 && t.open == 1:
			return "The only path checked" + between + " is open."
		case n == 1:
			return "The only path checked" + between + " is closed."
		case t.open == n && n == 2:
			return "Both paths checked" + between + " are open."
		case t.open == n:
			return fmt.Sprintf("All %d paths checked%s are open.", n, between)
		case t.open == 0:
			return noneOf(n) + " paths checked" + between + " is open."
		}
		return fmt.Sprintf("%d of the %d paths checked%s %s open.", t.open, n, between, are(t.open))
	}
	switch {
	case t.unproven == n && n == 1:
		return "The only path" + between + " couldn't be proven open or closed."
	case t.unproven == n:
		return noneOf(n) + " paths" + between + " could be proven open or closed."
	case t.open == 0:
		// It starts with what isn't known, so it can't be read as locked down.
		return fmt.Sprintf("%d of %d paths%s couldn't be proven. %s", t.unproven, n, between, othersClosed(t.closed))
	case t.closed == 0:
		return fmt.Sprintf("%d of %d paths%s %s open, and %d couldn't be proven.", t.open, n, between, are(t.open), t.unproven)
	}
	return fmt.Sprintf("%d of %d paths%s %s open, %d %s closed, and %d couldn't be proven.",
		t.open, n, between, are(t.open), t.closed, are(t.closed), t.unproven)
}

// adminSentence says how many of the paths reach an admin port.
func adminSentence(paths tally, ports []AdminPortPaths, between string) string {
	if len(ports) == 0 {
		if between != "" {
			return "No admin port is declared on a device in lab.yaml, so none was checked."
		}
		return "No admin port is declared in lab.yaml, so none was checked."
	}
	var admin tally
	var open, unproven []AdminPortPaths
	for _, p := range ports {
		admin.open, admin.closed, admin.unproven = admin.open+p.Open, admin.closed+p.Closed, admin.unproven+p.Unproven
		if p.Open > 0 {
			open = append(open, p)
		}
		if p.Unproven > 0 {
			unproven = append(unproven, p)
		}
	}
	n := admin.total()
	if admin.open > 0 {
		s := ""
		switch reach := " an admin port " + named(open) + "."; {
		// With a path unproven, these may not be all the open ones.
		case admin.open == paths.open && paths.unproven > 0 && admin.open == 1:
			s = "The one path" + between + " proven open reaches" + reach
		case admin.open == paths.open && paths.unproven > 0:
			s = fmt.Sprintf("The %d paths%s proven open reach", admin.open, between) + reach
		case admin.open == paths.open && admin.open == 1:
			s = "The only open path" + between + " reaches" + reach
		case admin.open == paths.open:
			s = fmt.Sprintf("The %d open paths%s reach", admin.open, between) + reach
		case admin.open == 1:
			s = "1 of the open paths" + between + " reaches" + reach
		default:
			s = fmt.Sprintf("%d of the open paths%s reach", admin.open, between) + reach
		}
		if admin.unproven == 0 {
			return s
		}
		more := "1 more path"
		if admin.unproven > 1 {
			more = fmt.Sprintf("%d more paths", admin.unproven)
		}
		more += between + " to an admin port "
		if !slices.EqualFunc(open, unproven, func(a, b AdminPortPaths) bool { return a.Port == b.Port }) {
			more += named(unproven) + " "
		}
		return s + " " + more + "couldn't be proven."
	}
	to := between + " to an admin port " + named(ports) + " "
	switch {
	case admin.unproven == 0 && n == 1:
		return "The only path" + to + "is closed."
	case admin.unproven == 0:
		return noneOf(n) + " paths" + to + "is open."
	case admin.unproven == n && n == 1:
		return "The only path" + to + "couldn't be proven open or closed."
	case admin.unproven == n:
		return noneOf(n) + " paths" + to + "could be proven open or closed."
	}
	return fmt.Sprintf("%d of the %d paths", admin.unproven, n) + to + "couldn't be proven. " + othersClosed(admin.closed)
}

// named lists ports in brackets: (SSH, 22; Postgres, 5432).
func named(ports []AdminPortPaths) string {
	var out []string
	for _, p := range ports {
		out = append(out, p.Name+", "+strconv.Itoa(p.Port))
	}
	return "(" + strings.Join(out, "; ") + ")"
}

func are(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func noneOf(n int) string {
	if n == 2 {
		return "Neither of the 2"
	}
	return fmt.Sprintf("None of the %d", n)
}

func othersClosed(n int) string {
	if n == 1 {
		return "The other is closed."
	}
	return fmt.Sprintf("The other %d are closed.", n)
}

// policySentence says how the policy file reads. It quotes nothing from the
// file: a rule is "grant 1", as the page's list of rules calls it.
func policySentence(a policy.AllowAll, closed int) string {
	switch a.State {
	case policy.AllowAllFound:
		if a.Rule == "" {
			return "This policy is allow-all: with no acls or grants section, Tailscale lets every device reach every other on every port."
		}
		return "This policy is allow-all: " + ruleName(a.Rule) + " lets every device reach every other on every port."
	case policy.AllowAllNotFound:
		return "This policy has no allow-all rule (* to * on every port)."
	}
	covers := ruleName(a.Rule) + " covers every device and port, but "
	if a.Rule == "" {
		covers = "with no acls or grants section it covers every device and port, but "
	}
	why := ""
	switch a.Cause {
	case policy.CausePosture:
		why = covers + "only for devices that meet its srcPosture."
	case policy.CauseDefaultPosture:
		why = covers + "defaultSrcPosture limits who it applies to."
	case policy.CauseVia:
		why = covers + "only through the routers in its via."
	case policy.CausePorts:
		why = "tailsuite can't read every port of " + ruleName(a.Rule) + "."
	case policy.CauseUnknownKey:
		why = "it has a key tailsuite doesn't know."
	case policy.CauseDuplicateKey:
		why = "it has a key written twice."
	case policy.CauseNull:
		why = "it has a null where a value belongs."
	case policy.CauseForm:
		why = "part of " + ruleName(a.Rule) + ", or of what it names, is missing or isn't in a form Tailscale's docs give there."
	case causeTofu:
		why = "tofu/ isn't tailsuite's module alone, so this policy may not be what it applies."
	case causeClosedPath:
		if closed == 1 {
			why = covers + "1 path was proven closed."
		} else {
			why = covers + fmt.Sprintf("%d paths were proven closed.", closed)
		}
	default:
		why = "tailsuite couldn't read it."
	}
	return "Can't tell whether this policy is allow-all: " + why
}

// ruleName turns a rule's pointer into its name, counted from 1: /grants/0
// is grant 1, and /acls/1 is acl 2, however the file capitalises them.
func ruleName(pointer string) string {
	section, index, _ := strings.Cut(strings.TrimPrefix(pointer, "/"), "/")
	i, _ := strconv.Atoi(index)
	name := "grant"
	if strings.EqualFold(section, "acls") {
		name = "acl"
	}
	return name + " " + strconv.Itoa(i+1)
}
