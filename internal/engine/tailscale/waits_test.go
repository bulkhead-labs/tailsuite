package tailscale

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// The conditions that tests with the tailscale tag wait for are here, in a
// file without the tag. Those tests need real credentials and an approval, so
// a mistake in a condition would only show up after it. TestWaits checks each
// condition against its examples on every pull request (0058).

// wait is a condition with examples of what meets it and what doesn't.
type wait[T any] struct {
	what    string
	met     func(T) bool
	yes, no []T
}

// waits are all those newWait made.
var waits []interface{ problems() []string }

func newWait[T any](what string, met func(T) bool, yes, no []T) *wait[T] {
	w := &wait[T]{what, met, yes, no}
	waits = append(waits, w)
	return w
}

// problems are the examples the condition judges wrongly, or lacks.
func (w *wait[T]) problems() []string {
	var out []string
	if len(w.yes) == 0 || len(w.no) == 0 {
		out = append(out, w.what+": it needs an example of what meets it, and one of what doesn't")
	}
	for _, v := range w.yes {
		if !w.met(v) {
			out = append(out, fmt.Sprintf("%s: not met by %+v", w.what, v))
		}
	}
	for _, v := range w.no {
		if w.met(v) {
			out = append(out, fmt.Sprintf("%s: met by %+v", w.what, v))
		}
	}
	return out
}

// waitFor reads until the condition is met, and returns what met it.
func waitFor[T any](ctx context.Context, w *wait[T], bound time.Duration, read func(context.Context) (T, error)) (T, error) {
	deadline := time.Now().Add(bound)
	for {
		v, err := read(ctx)
		if err == nil && w.met(v) {
			return v, nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return v, errors.Join(fmt.Errorf("never saw %s: last %+v", w.what, v), err, ctx.Err())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// reportBound is what a test needs after its own time: to remove its lab, and to say
// what it found.
const reportBound = 150 * time.Second

// What TestSubnetRoutes and TestNoApproverIsLeft may take, and what each leaves for the
// tests after it. TestSSHLogins needs no more than the 2 minutes here, and TestSSHForms
// comes last.
const (
	routesBound    = 5 * time.Minute
	approversBound = 2 * time.Minute
	afterApprovers = 2*time.Minute + reportBound + formsBound + reportBound
	afterRoutes    = approversBound + reportBound + afterApprovers
)

// limitWithin is how long a test may take when go test stops everything in left, and
// the tests after it need some of that. They get no more than half: a test that runs
// late still tries.
func limitWithin(left, most, after time.Duration) time.Duration {
	left -= reportBound
	return min(most, left-min(after, max(left, 0)/2))
}

func TestLimitWithin(t *testing.T) {
	const m = time.Minute
	for _, c := range []struct{ left, most, after, want time.Duration }{
		{20 * m, 12 * m, 0, 12 * m},
		{10 * m, 12 * m, 0, 7*m + 30*time.Second},
		{18 * m, 12 * m, 7*m + 30*time.Second, 8 * m},
		{12*m + 30*time.Second, 12 * m, 7*m + 30*time.Second, 5 * m},
		{2 * m, 12 * m, 0, -30 * time.Second},
	} {
		if got := limitWithin(c.left, c.most, c.after); got != c.want {
			t.Errorf("%s of %s, with %s for others: %s, want %s", c.most, c.left, c.after, got, c.want)
		}
	}
}

// In a branch run these tests share go test's 20 minutes. Whichever one hangs until its
// limit, and then takes all of its time to report, each other one still gets what it
// needs. In the run of 2026-12-31 the tests before them took 2 minutes.
//
// What a test needs is what it took on that day or, where it hasn't run there, on
// headscale or with a scripted API. To that comes 5 s for each time it saves a policy, as
// if Tailscale's API held back every one of them (ssh_forms_test.go).
func TestTheTestsShareTheirTime(t *testing.T) {
	tests := []struct {
		name               string
		most, after, needs time.Duration
	}{
		{"TestSubnetRoutes", routesBound, afterRoutes, 30 * time.Second},                // 20 s, and 2 saves
		{"TestNoApproverIsLeft", approversBound, afterApprovers, 40 * time.Second},      // 2 labs at once, and 4 saves
		{"TestSSHLogins", 12 * time.Minute, formsBound + reportBound, 75 * time.Second}, // 24 s, and 10 saves
		{"TestSSHForms", formsBound, 0, 30 * time.Second},                               // TestOnlyWhatIsOpenIsAsked
	}
	for hangs, late := range tests {
		left := 18 * time.Minute
		for i, c := range tests {
			limit := limitWithin(left, c.most, c.after)
			if limit < c.needs {
				t.Errorf("%s gets %s when %s hangs, and needs %s", c.name, limit, late.name, c.needs)
			}
			if i == hangs {
				left -= limit + reportBound
			} else {
				left -= c.needs
			}
		}
	}
}

// The waits of TestBareGrantsCompiledFilter.
var (
	hasIPv4 = newWait("a tailnet IPv4 address",
		func(nm engine.Netmap) bool { return slices.ContainsFunc(nm.Self, netip.Addr.Is4) },
		[]engine.Netmap{
			netmap(`{"SelfNode": {"Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]}}`),
			netmap(`{"SelfNode": {"Addresses": ["fd7a:115c:a1e0::1/128", "100.64.0.1/32"]}}`),
		},
		[]engine.Netmap{
			netmap(`{}`),
			netmap(`{"SelfNode": {"Addresses": ["fd7a:115c:a1e0::1/128"]}}`),
			netmap(`{"Peers": [{"Addresses": ["100.64.0.2/32"]}]}`),
		})

	// spikeRules are both rules of the positive policy.
	spikeRules = newWait("rules for TCP 8080 and UDP 8082",
		func(f engine.Filter) bool {
			return slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasPort(8080) }) &&
				slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasUDPPort(8082) })
		},
		[]engine.Filter{
			filterWith("tcp:8080", "udp:8082"),
			filterWith("udp:8082", "tcp:8080"),
		},
		[]engine.Filter{
			filterWith("tcp:8080"),
			filterWith("udp:8082"),
			filterWith("tcp:8080", "tcp:8082"),
			filterWith(), // as after a reset
		})

	noRules = newWait("a filter with no rules",
		func(f engine.Filter) bool { return len(f.Rules) == 0 },
		[]engine.Filter{filterWith()},
		[]engine.Filter{filterWith("tcp:8080"), filterWith("udp:8082")})

	answered = newWait("an answer",
		func(r agent.ProbeResult) bool { return r.Outcome == agent.Success },
		[]agent.ProbeResult{{Outcome: agent.Success, Connected: true}},
		[]agent.ProbeResult{
			{Outcome: agent.Timeout},
			{Outcome: agent.Timeout, Connected: true},
			{Outcome: agent.Refused},
			{Outcome: agent.Error, NoRoute: true},
		})

	closed = newWait("a probe that ends as a deny does", blocked,
		[]agent.ProbeResult{
			{Outcome: agent.Timeout},
			{Outcome: agent.Timeout, Sent: 3},
			{Outcome: agent.Error, NoRoute: true},
		},
		[]agent.ProbeResult{
			{Outcome: agent.Success, Connected: true},
			{Outcome: agent.Timeout, Connected: true},
			{Outcome: agent.Refused},
			{Outcome: agent.Error, Detail: "the agent's session ended"},
		})

	// bothMarkers is what every SSH server has to show after an apply.
	bothMarkers = newWait("both markers",
		func(s shown) bool { return s.filter && s.ssh },
		[]shown{
			markersIn(netmap(`{"PacketFilterRules": [`+filterMarker+`], "SSHPolicy": {"rules": [`+sshMarker+`]}}`), 41000),
			markersIn(netmap(`{"PacketFilterRules": [`+filterMarker+`], "SSHPolicy": {"rules": [{}, `+sshMarker+`]}}`), 41000),
		},
		[]shown{
			markersIn(netmap(`{}`), 41000),
			markersIn(netmap(`{"PacketFilterRules": [`+filterMarker+`]}`), 41000),
			markersIn(netmap(`{"PacketFilterRules": [`+filterMarker+`], "SSHPolicy": {"rules": []}}`), 41000),
			markersIn(netmap(`{"PacketFilterRules": [], "SSHPolicy": {"rules": [`+sshMarker+`]}}`), 41000),
			markersIn(netmap(`{"PacketFilterRules": [`+filterMarker+`], "SSHPolicy": {"rules": [`+sshMarker+`]}}`), 41001),
		})
)

// The waits of TestSubnetRoutes: what a router shows of a machine behind it.
var (
	serves = newWait("a machine's rule and marker in its router's filter, and its route in the router's own network map",
		func(b behind) bool { return b.Rule && b.Marker && b.Route },
		[]behind{routed(`"10.36.0.0/24"`, toPrinter, printerMarker), routed(`"10.36.0.0/24"`, printerMarker, toRouter, toPrinter)},
		[]behind{
			routed(``),
			routed(``, toPrinter, printerMarker), // no route
			routed(`"10.36.0.0/23"`, toPrinter, printerMarker), // another one
			routed(`"10.36.0.0/24"`, toPrinter),                // no marker
			routed(`"10.36.0.0/24"`, toPrinter, filterMarker),  // the filter's, which is to everything
			routed(`"10.36.0.0/24"`, printerMarker),            // no rule
			routed(`"10.36.0.0/24"`, toRouter, printerMarker),  // a rule to the router itself
		})

	servesNothing = newWait("no rule or marker for a machine, and no route to it",
		func(b behind) bool { return b == behind{} },
		[]behind{routed(``), routed(``, filterMarker), routed(``, toRouter), routed(`"10.39.0.0/24"`, filterMarker)},
		[]behind{routed(``, toPrinter), routed(``, printerMarker), routed(`"10.36.0.0/24"`), routed(``, toRouter, toPrinter)})

	leads = newWait("a rule for what's behind a router, and its route in the router's own network map",
		func(b behind) bool { return b.Rule && b.Route },
		[]behind{routed(`"10.36.0.0/24"`, toPrinter)},
		[]behind{routed(``), routed(`"10.36.0.0/23"`, toPrinter), routed(``, toPrinter, printerMarker), routed(`"10.36.0.0/24"`, toRouter)})
)

// What a router's filter may hold: a rule from laptop to the machine at 10.36.0.15, one
// to the router itself, and the machine's marker on port 41002.
const (
	toPrinter     = `{"SrcIPs": ["100.64.0.1"], "IPProto": [6], "DstPorts": [{"IP": "10.36.0.0/24", "Ports": {"First": 9100, "Last": 9100}}]}`
	toRouter      = `{"SrcIPs": ["100.64.0.1"], "IPProto": [6], "DstPorts": [{"IP": "100.64.0.2", "Ports": {"First": 9100, "Last": 9100}}]}`
	printerMarker = `{"SrcIPs": ["192.0.2.77"], "IPProto": [6], "DstPorts": [{"IP": "10.36.0.15", "Ports": {"First": 41002, "Last": 41002}}]}`
)

// routed is what a router with these routes on, and these rules, shows of that machine.
func routed(routes string, rules ...string) behind {
	if routes != "" {
		routes = ", " + routes
	}
	nm := netmap(`{"SelfNode": {"Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"` + routes + `]}, "PacketFilterRules": [` + strings.Join(rules, ",") + `]}`)
	return behindIn(nm, netip.MustParseAddr("100.64.0.1"), "10.36.0.0/24", "10.36.0.15", 41002)
}

// behind is what a router shows of a machine behind it: a rule that lets a device in to
// it, its marker, and that the route to it is on.
type behind struct{ Rule, Marker, Route bool }

// behindIn reads that of the machine at this address, for the device from, over TCP 9100.
func behindIn(nm engine.Netmap, from netip.Addr, route, machine string, marker uint16) behind {
	at := netip.MustParseAddr(machine)
	return behind{
		Rule:   nm.Filter.Admits(from, 6, 9100, at),
		Marker: nm.Filter.HasMachineMarker(marker, at),
		Route:  slices.Contains(nm.Routes, netip.MustParsePrefix(route)),
	}
}

// The markers of the apply on port 41000, as Tailscale compiles them.
const (
	filterMarker = `{"SrcIPs": ["192.0.2.77"], "IPProto": [6], "DstPorts": [{"IP": "*", "Ports": {"First": 41000, "Last": 41000}}]}`
	sshMarker    = `{"principals": [{"nodeIP": "100.64.0.1"}], "sshUsers": {"root": "", "tailsuite-marker-41000": "tailsuite-marker-41000"}, "action": {"accept": true}}`
)

// shown says which of an apply's markers a node shows.
type shown struct{ filter, ssh bool }

func markersIn(nm engine.Netmap, port uint16) shown {
	return shown{nm.Filter.HasMarker(port), nm.SSH.HasMarker(port)}
}

// blocked says whether a probe ended as a deny does: dropped in silence, or
// never sent because the tailnet has no route.
func blocked(r agent.ProbeResult) bool {
	return (r.Outcome == agent.Timeout && !r.Connected) || (r.Outcome == agent.Error && r.NoRoute)
}

// netmap reads what `tailscale debug netmap` prints. Addresses in examples
// are synthetic.
func netmap(json string) engine.Netmap {
	nm, err := engine.ParseNetmap([]byte(json))
	if err != nil {
		panic(err)
	}
	return nm
}

// filterWith is the filter Tailscale compiles for a grant of these, such as
// "udp:8082": a rule for each, with its protocol's number.
func filterWith(ports ...string) engine.Filter {
	var rules []string
	for _, p := range ports {
		proto, port, _ := strings.Cut(p, ":")
		number, ok := map[string]int{"tcp": 6, "udp": 17}[proto]
		if !ok {
			panic("no protocol in " + p)
		}
		rules = append(rules, fmt.Sprintf(`{
			"SrcIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
			"DstPorts": [
				{"IP": "100.64.0.2", "Ports": {"First": %[1]s, "Last": %[1]s}},
				{"IP": "fd7a:115c:a1e0::2", "Ports": {"First": %[1]s, "Last": %[1]s}}
			],
			"IPProto": [%[2]d]}`, port, number))
	}
	return netmap(`{"PacketFilterRules": [` + strings.Join(rules, ",") + `]}`).Filter
}

func TestWaits(t *testing.T) {
	if len(waits) == 0 {
		t.Fatal("no waits")
	}
	for _, w := range waits {
		for _, p := range w.problems() {
			t.Error(p)
		}
	}
}

// The mistake that cost #56 an approved run: waiting for a UDP rule with a
// check that reads only TCP.
func TestWaitsCatchATCPOnlyCheck(t *testing.T) {
	w := *spikeRules
	w.met = func(f engine.Filter) bool {
		return slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasPort(8080) }) &&
			slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasPort(8082) })
	}
	// Both filters with the two rules, and the one with 8082 over TCP.
	if p := w.problems(); len(p) != 3 {
		t.Errorf("%d problems, want 3: %q", len(p), p)
	}
	w = *spikeRules
	w.no = nil
	if len(w.problems()) == 0 {
		t.Error("a wait with no example of what doesn't meet it is fine")
	}
}

func TestWaitFor(t *testing.T) {
	// Met by the zero value, which is what a failed read gives.
	zero := &wait[int]{what: "zero", met: func(n int) bool { return n == 0 }}
	failed := errors.New("read failed")
	for name, tc := range map[string]struct {
		read func(n int) (int, error) // n counts the reads, from 1
		took time.Duration
		err  string
	}{
		"met at once":           {func(int) (int, error) { return 0, nil }, 0, ""},
		"met later":             {func(n int) (int, error) { return max(3-n, 0), nil }, 500 * time.Millisecond, ""},
		"read errors, then met": {func(n int) (int, error) { return 0, map[bool]error{true: failed}[n < 3] }, 500 * time.Millisecond, ""},
		"never met":             {func(int) (int, error) { return 7, nil }, 1250 * time.Millisecond, "never saw zero: last 7"},
		"never read":            {func(int) (int, error) { return 0, failed }, 1250 * time.Millisecond, "read failed"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began, n := time.Now(), 0
				_, err := waitFor(t.Context(), zero, time.Second, func(context.Context) (int, error) { n++; return tc.read(n) })
				if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
					t.Errorf("err %v, want %q", err, tc.err)
				}
				if took := time.Since(began); took != tc.took {
					t.Errorf("took %v, want %v", took, tc.took)
				}
			})
		})
	}
	t.Run("context ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			began := time.Now()
			_, err := waitFor(ctx, zero, time.Hour, func(context.Context) (int, error) { return 7, nil })
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 2*time.Second {
				t.Errorf("err %v after %v", err, time.Since(began))
			}
		})
	})
}

// TestTaggedTestsWaitHere keeps the conditions here: a file with the tailscale
// tag may not wait for one by itself.
func TestTaggedTestsWaitHere(t *testing.T) {
	repo := os.DirFS("../../..")
	tagged := 0
	err := fs.WalkDir(repo, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != "." && strings.HasPrefix(d.Name(), ".") {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := fs.ReadFile(repo, path)
		if err != nil || !bytes.Contains(src, []byte("//go:build")) {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil || !needsTailscale(f) {
			return err
		}
		tagged++
		for _, p := range pollsByItself(fset, f) {
			t.Errorf("%s. Put the condition in internal/engine/tailscale/waits_test.go, with examples of what meets it and what doesn't, and call waitFor: every pull request then checks it without credentials", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if tagged == 0 {
		t.Error("found no file with the tailscale tag")
	}
}

// needsTailscale says whether the file's build constraint names the tag.
func needsTailscale(f *ast.File) bool {
	found := false
	for _, group := range f.Comments {
		for _, c := range group.List {
			if c.Pos() > f.Package || !constraint.IsGoBuild(c.Text) {
				continue
			}
			if expr, err := constraint.Parse(c.Text); err == nil {
				expr.Eval(func(tag string) bool { found = found || tag == "tailscale"; return true })
			}
		}
	}
	return found
}

// pollsByItself finds a pause in a loop, a ticker, and a wait whose examples
// would only run with the file's tag.
func pollsByItself(fset *token.FileSet, f *ast.File) []string {
	var out []string
	add := func(n ast.Node, what string) {
		if s := fmt.Sprintf("%s: %s", fset.Position(n.Pos()), what); !slices.Contains(out, s) {
			out = append(out, s) // a loop in a loop is walked twice
		}
	}
	// calls finds uses of time's functions with these names.
	calls := func(in ast.Node, names ...string) {
		ast.Inspect(in, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains(names, s.Sel.Name) {
				if x, ok := s.X.(*ast.Ident); ok && x.Name == "time" {
					add(n, "time."+s.Sel.Name+" polls")
				}
			}
			return true
		})
	}
	calls(f, "Tick", "NewTicker")
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			calls(n, "Sleep", "After", "NewTimer")
		case *ast.Ident:
			if n.Name == "newWait" {
				add(n, "a wait in a file with a tag")
			}
		case *ast.CompositeLit:
			if i, ok := n.Type.(*ast.IndexExpr); ok {
				if x, ok := i.X.(*ast.Ident); ok && x.Name == "wait" {
					add(n, "a wait in a file with a tag")
				}
			}
		}
		return true
	})
	return out
}

func TestPollsByItself(t *testing.T) {
	for name, tc := range map[string]struct {
		tag, body string
		want      int
	}{
		"a polling loop":        {"tailscale", `for { if ok() { break }; time.Sleep(time.Second) }`, 1},
		"with another tag":      {"tailscale && unix", `for range 9 { <-time.After(time.Second) }`, 1},
		"a loop in a loop":      {"tailscale", `for { for { time.Sleep(1) } }`, 1},
		"a ticker":              {"tailscale", `tick := time.NewTicker(1); for { <-tick.C }`, 1},
		"a loop over a ticker":  {"tailscale", `for range time.Tick(1) { ok() }`, 1},
		"newWait":               {"tailscale", `newWait("x", ok, nil, nil)`, 1},
		"a wait":                {"tailscale", `_ = &wait[int]{what: "x"}`, 1},
		"clean":                 {"tailscale", `waitFor(ctx, closed, 15*time.Second, read)`, 0},
		"a loop without pauses": {"tailscale", `for _, n := range nodes { d := time.Now().Add(time.Second); waitFor(ctx, n, d, read) }`, 0},
		"a pause without loops": {"tailscale", `time.Sleep(2 * time.Second)`, 0},
		"without the tag":       {"integration", `for { time.Sleep(1) }`, 0},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x_test.go", "//go:build "+tc.tag+"\n\npackage x\n\nfunc f() {\n"+tc.body+"\n}\n", parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		if needsTailscale(f) {
			got = pollsByItself(fset, f)
		}
		if len(got) != tc.want {
			t.Errorf("%s: %q, want %d", name, got, tc.want)
		}
		for _, p := range got {
			if !strings.HasPrefix(p, "x_test.go:6:") {
				t.Errorf("%s: %q doesn't name the line", name, p)
			}
		}
	}
}
