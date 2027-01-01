package runner

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Compare returns human-readable differences between two runs' structured
// results, or nil when they agree (decision 0044). It is order-independent
// over tests, pairs, warnings and structured refusals.
//
// It compares:
//   - the run: Engine, Version, Profile, Strict, Warnings (sorted), every
//     Summary count, and Exit;
//   - each test by Name: Result, Cause, the SSH login it tries, Skipped and
//     SkippedBy (its Flag and Value);
//   - each pair keyed by (From, To, Probe): Result, Cause, Through, where a
//     login was refused, and Refusals as structured fields (Engine, Capability,
//     Rule, Change);
//   - the matrix (0048): whether there is one, why it was skipped, and each
//     cell keyed by (From, To, Protocol, Port): State, Cause and Refusals;
//   - the SSH logins (0074): whether there are any, the accounts, why they were
//     left out, and each login keyed by (From, To, Login): State, StoppedAt, Cause
//     and Refusals;
//   - the headline (0050), all of it, its sentences included;
//   - the baseline pack (0053): whether findings fail, and each check by Name,
//     its Result, Proof, Title, Cause, AllowAll, Entries and why it was
//     skipped, each of its rules, and each path as a cell of the matrix, with
//     Service, StandIn and ExpectedBy.
//
// It ignores prose Reason, probe Outcome and Control, the rest of a half,
// timings, run IDs and marker ports: those explain a verdict or vary
// between two valid labs, not what was proven. Structured Cause and
// Refusals still catch an UNKNOWN or REFUSED for a different reason.
func Compare(a, b *Run) []string {
	if a == nil || b == nil {
		if a == nil && b == nil {
			return nil
		}
		return []string{"one run is missing"}
	}
	var diffs []string
	add := func(format string, args ...any) {
		diffs = append(diffs, fmt.Sprintf(format, args...))
	}
	if a.Engine != b.Engine {
		add("engine: %q != %q", a.Engine, b.Engine)
	}
	if a.Version != b.Version {
		add("version: %q != %q", a.Version, b.Version)
	}
	if a.Profile != b.Profile {
		add("profile: %q != %q", a.Profile, b.Profile)
	}
	if a.Strict != b.Strict {
		add("strict: %v != %v", a.Strict, b.Strict)
	}
	wa, wb := slices.Clone(a.Warnings), slices.Clone(b.Warnings)
	slices.Sort(wa)
	slices.Sort(wb)
	if !slices.Equal(wa, wb) {
		add("warnings: %q != %q", wa, wb)
	}
	if a.Summary.Pass != b.Summary.Pass {
		add("summary.pass: %d != %d", a.Summary.Pass, b.Summary.Pass)
	}
	if a.Summary.Fail != b.Summary.Fail {
		add("summary.fail: %d != %d", a.Summary.Fail, b.Summary.Fail)
	}
	if a.Summary.Unknown != b.Summary.Unknown {
		add("summary.unknown: %d != %d", a.Summary.Unknown, b.Summary.Unknown)
	}
	if a.Summary.Refused != b.Summary.Refused {
		add("summary.refused: %d != %d", a.Summary.Refused, b.Summary.Refused)
	}
	if a.Summary.Skipped != b.Summary.Skipped {
		add("summary.skipped: %d != %d", a.Summary.Skipped, b.Summary.Skipped)
	}
	if a.Exit != b.Exit {
		add("exit: %d != %d", a.Exit, b.Exit)
	}

	ta, dupsA := indexTests(a.Tests)
	tb, dupsB := indexTests(b.Tests)
	if len(dupsA) > 0 {
		add("tests with duplicate names in the first run: %q", dupsA)
	}
	if len(dupsB) > 0 {
		add("tests with duplicate names in the second run: %q", dupsB)
	}
	names := map[string]bool{}
	for n := range ta {
		names[n] = true
	}
	for n := range tb {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	for _, name := range sorted {
		aTest, inA := ta[name]
		bTest, inB := tb[name]
		switch {
		case !inA:
			add("test %q is only in the second run", name)
			continue
		case !inB:
			add("test %q is only in the first run", name)
			continue
		}
		if aTest.Result != bTest.Result {
			add("test %q result: %s != %s", name, aTest.Result, bTest.Result)
		}
		if aTest.Cause != bTest.Cause {
			add("test %q cause: %q != %q", name, aTest.Cause, bTest.Cause)
		}
		if aTest.SSH != bTest.SSH {
			add("test %q login: %q != %q", name, aTest.SSH, bTest.SSH)
		}
		if aTest.Skipped != bTest.Skipped || !sameSkip(aTest.SkippedBy, bTest.SkippedBy) {
			add("test %q skipped: %s != %s", name, skipString(aTest.Skipped, aTest.SkippedBy), skipString(bTest.Skipped, bTest.SkippedBy))
		}
		comparePairs(name, aTest.Pairs, bTest.Pairs, add)
	}
	compareMatrices(a.Matrix, b.Matrix, add)
	compareLogins(a.Logins, b.Logins, add)
	compareHeadlines(a.Headline, b.Headline, add)
	compareBaselines(a.Baseline, b.Baseline, add)
	return diffs
}

func compareBaselines(a, b *Baseline, add func(string, ...any)) {
	switch {
	case a == nil && b == nil:
		return
	case b == nil:
		add("baseline is only in the first run")
		return
	case a == nil:
		add("baseline is only in the second run")
		return
	}
	if a.Fails != b.Fails {
		add("baseline fails: %v != %v", a.Fails, b.Fails)
	}
	if a.Summary != b.Summary {
		add("baseline summary: %+v != %+v", a.Summary, b.Summary)
	}
	names := func(b *Baseline) []string {
		var out []string
		for _, c := range b.Checks {
			out = append(out, c.Name)
		}
		return out
	}
	if na, nb := names(a), names(b); !slices.Equal(na, nb) {
		add("baseline checks: %q != %q", na, nb)
		return
	}
	for i, x := range a.Checks {
		y := b.Checks[i]
		at := fmt.Sprintf("baseline check %q", x.Name)
		differ := func(what string, x, y any) {
			if fmt.Sprint(x) != fmt.Sprint(y) {
				add("%s %s: %v != %v", at, what, x, y)
			}
		}
		if x.Skipped != y.Skipped || !sameSkip(x.SkippedBy, y.SkippedBy) {
			add("%s skipped: %s != %s", at, skipString(x.Skipped, x.SkippedBy), skipString(y.Skipped, y.SkippedBy))
		}
		differ("result", x.Result, y.Result)
		differ("proof", x.Proof, y.Proof)
		differ("title", x.Title, y.Title)
		differ("cause", x.Cause, y.Cause)
		differ("allow-all", x.AllowAll, y.AllowAll)
		differ("entries", x.Entries, y.Entries)
		differ("number of rules", len(x.Rules), len(y.Rules))
		comparePaths(at, x.Paths, y.Paths, add)
		for j := range min(len(x.Rules), len(y.Rules)) {
			rx, ry := x.Rules[j], y.Rules[j]
			differ(fmt.Sprintf("rule %d", j), rx.Rule, ry.Rule)
			differ("result of "+rx.Rule, rx.Result, ry.Result)
			differ("cause of "+rx.Rule, rx.Cause, ry.Cause)
			comparePaths(at+" "+rx.Rule, rx.Paths, ry.Paths, add)
		}
	}
}

func comparePaths(what string, a, b []BaselinePath, add func(string, ...any)) {
	cells := func(ps []BaselinePath) *Matrix {
		m := &Matrix{}
		for _, p := range ps {
			m.Cells = append(m.Cells, p.CellResult)
		}
		return m
	}
	compareMatrices(cells(a), cells(b), func(format string, args ...any) {
		add(what+": "+strings.Replace(format, "matrix cell", "path", 1), args...)
	})
	if len(a) != len(b) {
		return // said above, path by path
	}
	for i, x := range a {
		if y := b[i]; x.Service != y.Service || x.StandIn != y.StandIn || x.ExpectedBy != y.ExpectedBy {
			add("%s: path %s → %s: service %q, stand-in %v, expected by %q != %q, %v, %q", what, x.From, x.target(), x.Service, x.StandIn, x.ExpectedBy, y.Service, y.StandIn, y.ExpectedBy)
		}
	}
}

func compareHeadlines(a, b *Headline, add func(string, ...any)) {
	switch {
	case a == nil && b == nil:
		return
	case b == nil:
		add("headline is only in the first run")
		return
	case a == nil:
		add("headline is only in the second run")
		return
	}
	if a.Title != b.Title {
		add("headline title: %q != %q", a.Title, b.Title)
	}
	if a.Detail != b.Detail {
		add("headline detail: %q != %q", a.Detail, b.Detail)
	}
	if a.Logins != b.Logins {
		add("headline logins: %q != %q", a.Logins, b.Logins)
	}
	if a.Policy != b.Policy {
		add("headline policy: %q != %q", a.Policy, b.Policy)
	}
	if a.Leads != b.Leads {
		add("headline leads: %v != %v", a.Leads, b.Leads)
	}
	if !slices.Equal(a.AdminPorts, b.AdminPorts) {
		add("headline admin ports: %+v != %+v", a.AdminPorts, b.AdminPorts)
	}
	if a.AllowAll != b.AllowAll {
		add("headline allow-all: %+v != %+v", a.AllowAll, b.AllowAll)
	}
}

func indexTests(tests []TestResult) (map[string]TestResult, []string) {
	out := map[string]TestResult{}
	var dups []string
	for _, t := range tests {
		if _, ok := out[t.Name]; ok && !slices.Contains(dups, t.Name) {
			dups = append(dups, t.Name)
		}
		out[t.Name] = t
	}
	slices.Sort(dups)
	return out, dups
}

func sameSkip(a, b *suite.Skip) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Flag == b.Flag && a.Value == b.Value
}

func skipString(skipped string, by *suite.Skip) string {
	if by == nil {
		return fmt.Sprintf("%q", skipped)
	}
	return fmt.Sprintf("%q (by %s %q)", skipped, by.Flag, by.Value)
}

type pairKey struct {
	from, to, probe string
}

func (k pairKey) String() string {
	return fmt.Sprintf("(%s -> %s, %s)", k.from, k.to, k.probe)
}

func comparePairs(test string, a, b []PairResult, add func(string, ...any)) {
	index := func(ps []PairResult) map[pairKey][]PairResult {
		out := map[pairKey][]PairResult{}
		for _, p := range ps {
			k := pairKey{from: p.From, to: p.To, probe: p.Probe}
			out[k] = append(out[k], p)
		}
		for k := range out {
			slices.SortFunc(out[k], func(x, y PairResult) int {
				return strings.Compare(pairSignature(x), pairSignature(y))
			})
		}
		return out
	}
	ia, ib := index(a), index(b)
	keys := map[pairKey]bool{}
	for k := range ia {
		keys[k] = true
	}
	for k := range ib {
		keys[k] = true
	}
	sorted := make([]pairKey, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	slices.SortFunc(sorted, func(x, y pairKey) int {
		if c := strings.Compare(x.from, y.from); c != 0 {
			return c
		}
		if c := strings.Compare(x.to, y.to); c != 0 {
			return c
		}
		return strings.Compare(x.probe, y.probe)
	})
	for _, k := range sorted {
		pa, pb := ia[k], ib[k]
		if len(pa) != len(pb) {
			add("test %q pair %s: %d pair(s) != %d pair(s)", test, k, len(pa), len(pb))
			continue
		}
		for i := range pa {
			x, y := pa[i], pb[i]
			if x.Result != y.Result {
				add("test %q pair %s result: %s != %s", test, k, x.Result, y.Result)
			}
			if x.Cause != y.Cause {
				add("test %q pair %s cause: %q != %q", test, k, x.Cause, y.Cause)
			}
			if tx, ty := x.by(), y.by(); tx != ty {
				add("test %q pair %s through: %+v != %+v", test, k, tx, ty)
			}
			if x.stoppedAt() != y.stoppedAt() {
				add("test %q pair %s refused at: %q != %q", test, k, x.stoppedAt(), y.stoppedAt())
			}
			ra, rb := refusalStrings(x.Refusals), refusalStrings(y.Refusals)
			if !slices.Equal(ra, rb) {
				add("test %q pair %s refusals: %v != %v", test, k, ra, rb)
			}
		}
	}
}

func pairSignature(p PairResult) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s", p.Result, p.Cause, p.stoppedAt(), strings.Join(refusalStrings(p.Refusals), "\x01"))
}

func refusalStrings(refusals []suite.Refusal) []string {
	out := make([]string, len(refusals))
	for i, r := range refusals {
		out[i] = fmt.Sprintf("engine=%s capability=%s rule=%s change=%s", r.Engine, r.Capability, r.Rule, r.Change)
	}
	slices.Sort(out)
	return out
}

// cellKey is one path of the matrix.
type cellKey struct {
	from, to, protocol string
	port               int
}

func (k cellKey) String() string {
	return fmt.Sprintf("(%s -> %s:%d/%s)", k.from, k.to, k.port, k.protocol)
}

func compareMatrices(a, b *Matrix, add func(string, ...any)) {
	switch {
	case a == nil && b == nil:
		return
	case b == nil:
		add("matrix is only in the first run")
		return
	case a == nil:
		add("matrix is only in the second run")
		return
	}
	if a.Skipped != b.Skipped || !sameSkip(a.SkippedBy, b.SkippedBy) {
		add("matrix skipped: %s != %s", skipString(a.Skipped, a.SkippedBy), skipString(b.Skipped, b.SkippedBy))
	}
	index := func(which string, m *Matrix) map[cellKey]CellResult {
		out := map[cellKey]CellResult{}
		for _, c := range m.Cells {
			k := cellKey{c.From, c.To, c.Protocol, c.Port}
			if _, ok := out[k]; ok {
				add("matrix cell %s is twice in the %s run", k, which)
			}
			out[k] = c
		}
		return out
	}
	ia, ib := index("first", a), index("second", b)
	both := maps.Clone(ia)
	maps.Copy(both, ib)
	for _, k := range slices.SortedFunc(maps.Keys(both), func(x, y cellKey) int {
		return cmp.Or(strings.Compare(x.to, y.to), cmp.Compare(x.port, y.port), strings.Compare(x.protocol, y.protocol), strings.Compare(x.from, y.from))
	}) {
		x, inA := ia[k]
		y, inB := ib[k]
		switch {
		case !inA:
			add("matrix cell %s is only in the second run", k)
			continue
		case !inB:
			add("matrix cell %s is only in the first run", k)
			continue
		}
		if x.State != y.State {
			add("matrix cell %s state: %s != %s", k, x.State, y.State)
		}
		if x.Cause != y.Cause {
			add("matrix cell %s cause: %q != %q", k, x.Cause, y.Cause)
		}
		if ra, rb := refusalStrings(x.Refusals), refusalStrings(y.Refusals); !slices.Equal(ra, rb) {
			add("matrix cell %s refusals: %v != %v", k, ra, rb)
		}
	}
}

func compareLogins(a, b *Logins, add func(string, ...any)) {
	switch {
	case a == nil && b == nil:
		return
	case b == nil:
		add("SSH logins are only in the first run")
		return
	case a == nil:
		add("SSH logins are only in the second run")
		return
	}
	if a.Skipped != b.Skipped || !sameSkip(a.SkippedBy, b.SkippedBy) {
		add("SSH logins skipped: %s != %s", skipString(a.Skipped, a.SkippedBy), skipString(b.Skipped, b.SkippedBy))
	}
	if a.NoServer != b.NoServer {
		add("SSH logins with no server: %v != %v", a.NoServer, b.NoServer)
	}
	if !slices.Equal(a.Accounts, b.Accounts) || a.Ordinary != b.Ordinary {
		add("SSH logins as: %q (ordinary %q) != %q (ordinary %q)", a.Accounts, a.Ordinary, b.Accounts, b.Ordinary)
	}
	type key struct{ to, login, from string }
	index := func(which string, l *Logins) map[key]LoginResult {
		out := map[key]LoginResult{}
		for _, c := range l.Cells {
			k := key{c.To, c.Login, c.From}
			if _, ok := out[k]; ok {
				add("SSH login %s → %s is twice in the %s run", c.From, c.target(), which)
			}
			out[k] = c
		}
		return out
	}
	ia, ib := index("first", a), index("second", b)
	both := maps.Clone(ia)
	maps.Copy(both, ib)
	for _, k := range slices.SortedFunc(maps.Keys(both), func(x, y key) int {
		return cmp.Or(strings.Compare(x.to, y.to), strings.Compare(x.login, y.login), strings.Compare(x.from, y.from))
	}) {
		at := fmt.Sprintf("SSH login %s → %s as %s", k.from, k.to, k.login)
		x, inA := ia[k]
		y, inB := ib[k]
		switch {
		case !inA:
			add("%s is only in the second run", at)
			continue
		case !inB:
			add("%s is only in the first run", at)
			continue
		}
		if x.State != y.State {
			add("%s state: %s != %s", at, x.State, y.State)
		}
		if x.StoppedAt != y.StoppedAt {
			add("%s refused at: %q != %q", at, x.StoppedAt, y.StoppedAt)
		}
		if x.Cause != y.Cause {
			add("%s cause: %q != %q", at, x.Cause, y.Cause)
		}
		if ra, rb := refusalStrings(x.Refusals), refusalStrings(y.Refusals); !slices.Equal(ra, rb) {
			add("%s refusals: %v != %v", at, ra, rb)
		}
	}
}
