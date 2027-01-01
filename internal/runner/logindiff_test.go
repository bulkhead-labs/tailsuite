package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The SSH logins of a diff (0074). TestDiff/logins is the evidence, on real labs.

// loginSide is a version whose devices "a" and "b tcp:80" have an open path between
// them, and whose servers were tried as loginsAs has it: the letters of each server
// are its logins, those as root and then those as deploy, from n0, n1 and so on.
// With no letters, its lab.yaml has no SSH server.
func loginSide(root, deploy string) DiffSide {
	s := side([]string{"a", "b tcp:80"}, "a>b:80 open")
	if root+deploy == "" {
		return s
	}
	s.Run.Logins = loginsAs(root, deploy)
	s.Lab = loginLab(len(root))
	return s
}

// loginLab has one SSH server and n other devices.
func loginLab(n int) project.Lab {
	lab := project.Lab{Devices: map[string]project.LabDevice{"server": {SSH: true}}}
	for i := range n {
		lab.Devices[fmt.Sprintf("n%d", i)] = project.LabDevice{}
	}
	return lab
}

// Every pair of states, one that this version doesn't know included. Only an accepted
// login, a demanded check and a proven refusal compare, and a refusal that moved from
// the network to the SSH rule is still one.
func TestLoginChange(t *testing.T) {
	type state struct {
		name string
		l    *LoginResult
		kind string // in, check, out, or "" for not proven
	}
	control := &Control{From: "a", Alive: true}
	states := []state{
		{"none", nil, "none"},
		{"accepted", &LoginResult{State: LoginAccepted}, "in"},
		{"at the SSH rule", &LoginResult{State: LoginDenied, StoppedAt: stoppedAtSSH, Control: control}, "out"},
		{"at the network", &LoginResult{State: LoginDenied, StoppedAt: stoppedAtNetwork, Control: control}, "out"},
		{"denied nowhere", &LoginResult{State: LoginDenied}, ""},
		{"denied somewhere new", &LoginResult{State: LoginDenied, StoppedAt: "moon"}, ""},
		{"UNKNOWN", &LoginResult{State: LoginUnknown}, ""},
		{"a check", &LoginResult{State: LoginCheck, Control: control}, "check"},
		{"a check from before there were any", &LoginResult{State: LoginUnknown, Cause: "check-demanded"}, ""},
		{"a state from later on", &LoginResult{State: "moon"}, ""},
		{"REFUSED", &LoginResult{State: LoginRefused}, ""},
	}
	for _, base := range states {
		for _, now := range states {
			want := ChangeNotCompared
			switch {
			case base.l == nil && now.l == nil:
			case base.l == nil:
				want = ChangeOnlyNow
			case now.l == nil:
				want = ChangeOnlyBase
			case base.kind == "" || now.kind == "":
			case base.kind == now.kind:
				want = ChangeNone
			case base.kind == "check" && now.kind == "in":
				want = ChangeCheckDropped
			case base.kind == "in" && now.kind == "check":
				want = ChangeCheckAdded
			case base.kind == "out":
				want = ChangeOpens
			default:
				want = ChangeCloses
			}
			if got := loginChange(base.l, now.l); got != want {
				t.Errorf("%s to %s: %s, want %s", base.name, now.name, got, want)
			}
		}
	}
}

func TestDiffLoginTitle(t *testing.T) {
	for _, c := range []struct{ baseRoot, baseDeploy, nowRoot, nowDeploy, want string }{
		{"ss", "aa", "as", "aa", "1 SSH login opens, 0 close, 3 unchanged"},
		{"ss", "na", "aa", "ss", "2 SSH logins newly open, 1 closes, 1 unchanged"},
		{"ssu", "aaa", "asa", "aaa", "1 SSH login opens, 0 close, 4 unchanged, 1 couldn't be compared"},
		{"sss", "aaa", "nnn", "aas", "None of the 6 SSH logins checked opens, 1 closes, 5 unchanged"},
		{"s", "a", "s", "a", "Neither of the 2 SSH logins checked opens, 0 close, 2 unchanged"},
		{"sss", "aaa", "ssu", "aar", "2 SSH logins couldn't be compared. Of the other 4 checked, none opens, 0 close, 4 unchanged"},
		{"s", "a", "u", "s", "1 SSH login couldn't be compared. The other one checked closes"},
		{"s", "a", "u", "a", "1 SSH login couldn't be compared. The other one checked is unchanged"},
		{"uuu", "rrr", "aaa", "sss", "None of the 6 SSH logins could be compared"},
		{"u", "r", "a", "a", "Neither of the 2 SSH logins could be compared"},
		{"s", "a", "sa", "au", "Neither of the 2 SSH logins checked in both versions opens, 0 close, 2 unchanged. 2 more are only in this version (1 accepted, 1 not proven)"},
		{"ssa", "aau", "sa", "aa", "1 SSH login opens, 0 close, 3 unchanged. 2 more were only in the base (1 accepted, 1 not proven)"},
		{"", "", "s", "a", "No SSH login is in both versions. 2 are only in this version (1 accepted)"},
		{"ssc", "aca", "ccs", "acc", "2 SSH logins newly open, 1 closes, 1 gains a check, 2 unchanged"},
		{"cca", "sss", "aaa", "sss", "None of the 6 SSH logins checked opens, 0 close, 2 lose their check, 4 unchanged"},
		{"caa", "aau", "acc", "ccs", "1 SSH login couldn't be compared. Of the other 5 checked, none opens, 0 close, 1 loses its check, 4 gain a check, 0 unchanged"},
		{"c", "u", "a", "a", "1 SSH login couldn't be compared. The other one checked loses its check"},
		{"a", "u", "c", "a", "1 SSH login couldn't be compared. The other one checked gains a check"},
		{"c", "u", "c", "a", "1 SSH login couldn't be compared. The other one checked is unchanged"},
		{"", "", "ca", "cu", "No SSH login is in both versions. 4 are only in this version (1 accepted, 2 asked for a check, 1 not proven)"},
		{"r", "s", "", "", "No SSH login is in both versions. 2 were only in the base (0 accepted, 1 not proven)"},
	} {
		d := diff(t, loginSide(c.baseRoot, c.baseDeploy), loginSide(c.nowRoot, c.nowDeploy))
		if d.Logins.Title != c.want {
			t.Errorf("%+v:\n %q, want\n %q", c, d.Logins.Title, c.want)
		}
		if !strings.Contains(diffText(t, d), "\n\n"+c.want+"\n") {
			t.Errorf("%+v: the text lacks its title:\n%s", c, diffText(t, d))
		}
		if d.Summary != (DiffSummary{Unchanged: 1}) {
			t.Errorf("%+v: the logins are counted as paths: %+v", c, d.Summary)
		}
	}
}

// Every mix of up to four logins on two sides, each accepted, asked for a
// check, refused or not proven:
// the title's numbers are the cells', each in its own place, and with one not proven
// it never says that none opens, or that all is unchanged, of more than it compared.
func TestDiffLoginTitleNeverRoundsUp(t *testing.T) {
	const checks = `(?: (\d+) loses? (?:its|their) check,)?(?: (\d+) gains? a check,)?`
	opens := regexp.MustCompile(`^(\d+) SSH logins? (?:opens|newly open), (\d+) closes?,` + checks + ` (\d+) unchanged(?:, (\d+) couldn't be compared)?$`)
	none := regexp.MustCompile(`^(?:None|Neither) of the (\d+) SSH logins checked opens, (\d+) closes?,` + checks + ` (\d+) unchanged$`)
	some := regexp.MustCompile(`^(\d+) SSH logins? couldn't be compared\. (?:Of the other (\d+) checked, none opens, (\d+) closes?,` + checks + ` (\d+) unchanged|The other one checked (closes|is unchanged|loses its check|gains a check))$`)
	nothing := regexp.MustCompile(`^(?:None|Neither) of the (\d+) SSH logins could be compared$`)
	mixes := 0
	for _, n := range []int{2, 4} {
		for i := range pow(16, n) {
			base, now := "", ""
			for x := i; len(base) < n; x /= 16 {
				base, now = base+string("ascu"[x%4]), now+string("ascu"[x/4%4])
			}
			mixes++
			var want LoginDiffSummary
			for k := range n {
				switch b, a := base[k], now[k]; {
				case b == 'u' || a == 'u':
					want.NotCompared++
				case b == a:
					want.Unchanged++
				case b == 'c' && a == 'a':
					want.CheckDropped++
				case b == 'a' && a == 'c':
					want.CheckAdded++
				case b == 's':
					want.Opens++
				default:
					want.Closes++
				}
			}
			l := diff(t, loginSide(base[:n/2], base[n/2:]), loginSide(now[:n/2], now[n/2:])).Logins
			at := base + " to " + now + ": " + strconv.Quote(l.Title)
			if *l.Summary != want {
				t.Fatalf("%s: %+v, want %+v", at, *l.Summary, want)
			}
			num := func(s string) int { v, _ := strconv.Atoi(s); return v }
			sum := func(opens, closes, dropped, added, unchanged, not string) LoginDiffSummary {
				return LoginDiffSummary{DiffSummary{Opens: num(opens), Closes: num(closes), Unchanged: num(unchanged), NotCompared: num(not)}, num(dropped), num(added)}
			}
			got := LoginDiffSummary{}
			if m := opens.FindStringSubmatch(l.Title); m != nil {
				got = sum(m[1], m[2], m[3], m[4], m[5], m[6])
			} else if m := none.FindStringSubmatch(l.Title); m != nil {
				got = sum("", m[2], m[3], m[4], m[5], "")
				if num(m[1]) != n {
					t.Errorf("%s doesn't count them all", at)
				}
			} else if m := some.FindStringSubmatch(l.Title); m != nil {
				got = sum("", m[3], m[4], m[5], m[6], m[1])
				switch m[7] {
				case "closes":
					got.Closes = 1
				case "is unchanged":
					got.Unchanged = 1
				case "loses its check":
					got.CheckDropped = 1
				case "gains a check":
					got.CheckAdded = 1
				}
				if m[2] != "" && num(m[2]) != n-got.NotCompared {
					t.Errorf("%s: the others aren't %d", at, n-got.NotCompared)
				}
			} else if m := nothing.FindStringSubmatch(l.Title); m != nil && num(m[1]) == n {
				got.NotCompared = n
			} else {
				t.Errorf("%s has no form that's known", at)
				continue
			}
			if got != want {
				t.Errorf("%s says %+v, want %+v", at, got, want)
			}
		}
	}
	if mixes != 256+65536 {
		t.Errorf("%d mixes", mixes)
	}
}

// The text, whole: the logins come after the paths that change, and apart from them.
func TestWriteDiffTextLogins(t *testing.T) {
	base, now := loginSide("nssa", "aaur"), loginSide("aasa", "asus")
	base.Run.Matrix.Cells[0].State, base.Run.Matrix.Cells[0].Reason = CellUnknown, "no answer"
	base.Run.Matrix.count()
	base.Run.Logins.Ordinary, now.Run.Logins.Ordinary = "deploy", "deploy"
	const want = `The only declared path couldn't be compared

2 SSH logins newly open, 1 closes, 3 unchanged, 2 couldn't be compared
  OPENS   n0 -> server as root
  OPENS   n1 -> server as root
  CLOSES  n1 -> server as deploy
The accounts of these logins: root, deploy (the name tailsuite gives to an ordinary account).
They're the lab's own, so this says what the policy did, not that your server has the account.

Paths that couldn't be compared (never counted as unchanged):
  a -> b on TCP 80
          base: UNKNOWN: no answer
          now:  open

SSH logins that couldn't be compared (never counted as unchanged):
  n2 -> server as deploy
          base: UNKNOWN: why
          now:  UNKNOWN: why
  n3 -> server as deploy
          base: REFUSED: why
          now:  refused at the SSH rule
`
	if got := diffText(t, diff(t, base, now)); got != want {
		t.Errorf("\n%s\nwant\n%s", got, want)
	}

	// A server that one version has: its logins neither open nor close, and those that
	// got in come first.
	const about = `

No SSH login is in both versions. 8 are only in this version (2 accepted, 3 not proven)
The accounts of these logins: root, deploy.
They're the lab's own, so this says what the policy did, not that your server has the account.

`
	const apart = `

SSH logins only in this version, so there's nothing to compare with:
  n1 -> server as root
  n0 -> server as deploy
          accepted
  n0 -> server as root
          refused at the SSH rule
  n1 -> server as deploy
  n2 -> server as deploy
          refused at the network
  n2 -> server as root
          UNKNOWN: why
  n3 -> server as root
  n3 -> server as deploy
          REFUSED: why
`
	onlyNow := diff(t, loginSide("", ""), loginSide("saur", "annr"))
	got := diffText(t, onlyNow)
	if !strings.Contains(got, about) || !strings.HasSuffix(got, apart) || strings.Contains(got, "OPENS") {
		t.Errorf("only now:\n%s\nwant\n%s%s", got, about, apart)
	}
	// Port 22 of the server is one more declared port.
	if want := (DiffPort{Device: "server", Protocol: "tcp", Port: 22}); !slices.Equal(onlyNow.Ports.OnlyNow, []DiffPort{want}) {
		t.Errorf("the ports only now: %+v", onlyNow.Ports.OnlyNow)
	}
	got = diffText(t, diff(t, loginSide("saur", "annr"), loginSide("", "")))
	in := strings.NewReplacer("8 are only in this version", "8 were only in the base", "only in this version", "only in the base")
	if !strings.Contains(got, in.Replace(about)) || !strings.HasSuffix(got, in.Replace(apart)) || strings.Contains(got, "CLOSES") {
		t.Errorf("only in the base:\n%s\nwant\n%s%s", got, in.Replace(about), in.Replace(apart))
	}

	// With nothing proven, nothing is said of what the policy did.
	got = diffText(t, diff(t, loginSide("u", "r"), loginSide("r", "u")))
	if strings.Contains(got, "the policy did") || !strings.Contains(got, "\nThe accounts of these logins: root, deploy.\n\n") {
		t.Errorf("nothing proven:\n%s", got)
	}
	// A state that says nothing of why, or that this version doesn't know.
	for want, l := range map[string]*LoginResult{"UNKNOWN": {State: LoginDenied}, "UNKNOWN: x": {State: "moon", Reason: "x"}, "check demanded": {State: LoginCheck, Reason: "x"}, "REFUSED": {State: LoginRefused}} {
		if got := saidLogin(l); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}

// A check beside a refusal opens or closes, and the line says that it's asked for.
// Beside an accepted login it does neither, and has lines of its own.
func TestWriteDiffTextChecks(t *testing.T) {
	got := diffText(t, diff(t, loginSide("sccac", "aanuc"), loginSide("csacc", "aanca")))
	_, got, _ = strings.Cut(got, "\n\n")
	const text = `1 SSH login opens, 1 closes, 2 lose their check, 1 gains a check, 4 unchanged, 1 couldn't be compared
  OPENS   n0 -> server as root (now asks for a check)
  CHECK DROPPED  n2 -> server as root
  CHECK DROPPED  n4 -> server as deploy
  CLOSES  n1 -> server as root (asked for a check)
  CHECK ADDED  n3 -> server as root
The accounts of these logins: root, deploy.
They're the lab's own, so this says what the policy did, not that your server has the account.

SSH logins that couldn't be compared (never counted as unchanged):
  n3 -> server as deploy
          base: UNKNOWN: why
          now:  check demanded
`
	if got != text {
		t.Errorf("\n%s\nwant\n%s", got, text)
	}
	got = diffText(t, diff(t, loginSide("", ""), loginSide("as", "cs")))
	if want := "  n0 -> server as root\n          accepted\n  n0 -> server as deploy\n          check demanded\n  n1 -> server as root\n"; !strings.Contains(got, want) {
		t.Errorf("only now:\n%s\nwant\n%s", got, want)
	}
}

// With no login to try, a diff says why, unless neither version has anything about
// them. None of that reads as a comparison.
func TestDiffLoginsWithNoServer(t *testing.T) {
	const (
		noServer = "SSH logins weren't compared: no device has ssh: true in either version's lab.yaml, so a change to the policy's ssh rules isn't seen here"
		alone    = "No SSH login to compare: that takes two devices, and ssh: true on one of them in lab.yaml"
	)
	neither := func() DiffSide { return loginSide("", "") }
	rules := func() DiffSide {
		s := neither()
		s.Run.Logins = &Logins{NoServer: true}
		return s
	}
	one := func() DiffSide {
		s := neither()
		s.Lab = loginLab(0)
		return s
	}
	for name, c := range map[string]struct {
		base, now DiffSide
		want      string
	}{
		"neither":                 {neither(), neither(), ""},
		"rules in both":           {rules(), rules(), noServer},
		"rules only now":          {neither(), rules(), noServer},
		"rules only in the base":  {rules(), neither(), noServer},
		"a server on its own":     {one(), one(), alone},
		"rules, and a lone one":   {one(), rules(), alone},
		"a lone one only in base": {one(), neither(), alone},
	} {
		d := diff(t, c.base, c.now)
		text, page := diffText(t, d), diffPage(t, d)
		in := checkPage(t, page)
		if c.want == "" {
			if d.Logins != nil || strings.Contains(text+page, "SSH") || strings.Contains(strings.ToLower(text+page), "login") {
				t.Errorf("%s: %+v\n%s\n%s", name, d.Logins, text, page)
			}
			continue
		}
		if d.Logins == nil || d.Logins.Title != c.want || d.Logins.Summary != nil || len(d.Logins.Cells) != 0 || d.Logins.NoServer != (c.want == noServer) {
			t.Errorf("%s: %+v, want %q", name, d.Logins, c.want)
		}
		if !strings.Contains(text, "\n\n"+c.want+"\n") || strings.Contains(text, "accounts") || !strings.Contains(in, strings.ReplaceAll(c.want, "'", "&#39;")) {
			t.Errorf("%s:\n%s\n%s", name, text, page)
		}
		if got := strings.Contains(page, "SSH servers, are checked"); got != (c.want == alone) {
			t.Errorf("%s: the page's last line names SSH servers: %t", name, got)
		}
	}
}

// When one version's logins were tried and the other's weren't, its ssh rules were tried
// on nothing, and the diff says so: a change that takes the last ssh: true away can
// let root in too. It says nothing of a version with no ssh rule and no server.
func TestDiffSaysWhoseRulesNothingTried(t *testing.T) {
	const noServer, alone = " ssh rules weren't tried: no device has ssh: true in its lab.yaml", ": that takes two devices, and its lab.yaml has one"
	tried := func() DiffSide { return loginSide("as", "ss") }
	plain := func() DiffSide { return loginSide("", "") }
	rules := func() DiffSide {
		s := plain()
		s.Run.Logins = &Logins{NoServer: true}
		return s
	}
	lone := func() DiffSide {
		s := plain()
		s.Lab = loginLab(0)
		return s
	}
	const now, was = "No SSH login is in both versions. 4 are only in this version (1 accepted)", "No SSH login is in both versions. 4 were only in the base (1 accepted)"
	for name, c := range map[string]struct {
		base, now DiffSide
		want      string
	}{
		"this version's server is gone":     {tried(), rules(), was + ". This version's" + noServer},
		"the base had none":                 {rules(), tried(), now + ". The base's" + noServer},
		"this version has one device":       {tried(), lone(), was + ". No login was tried on this version" + alone},
		"the base had one device":           {lone(), tried(), now + ". No login was tried on the base" + alone},
		"no server and no rules now":        {tried(), plain(), was},
		"no server and no rules in base":    {plain(), tried(), now},
		"both tried, whatever one may lack": {tried(), tried(), "None of the 4 SSH logins checked opens, 0 close, 4 unchanged"},
	} {
		d := diff(t, c.base, c.now)
		if d.Logins == nil || d.Logins.Title != c.want || d.Logins.NoServer {
			t.Errorf("%s: %+v, want %q", name, d.Logins, c.want)
			continue
		}
		page := diffPage(t, d)
		if in := checkPage(t, page); !strings.Contains(diffText(t, d), "\n\n"+c.want+"\n") || !strings.Contains(in, "\n\n"+strings.ReplaceAll(c.want, "'", "&#39;")+"\n") {
			t.Errorf("%s:\n%s", name, page)
		}
		if !strings.Contains(page, "or a login on a device without `ssh: true`, isn't seen here.\n") {
			t.Errorf("%s: the page doesn't say what it doesn't see:\n%s", name, page)
		}
	}
}

// A version whose logins aren't all there, or that tried others than its twin, makes
// no diff. It never reads as no change.
func TestDiffNeedsBothLoginTables(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(*DiffSide)
		want  string
	}{
		"no table":         {func(s *DiffSide) { s.Run.Logins = nil }, "logins aren't all there"},
		"a skipped table":  {func(s *DiffSide) { s.Run.Logins = &Logins{Skipped: "--run x"} }, "logins aren't all there"},
		"an empty one":     {func(s *DiffSide) { s.Run.Logins = &Logins{} }, "logins aren't all there"},
		"one login short":  {func(s *DiffSide) { s.Run.Logins.Cells = s.Run.Logins.Cells[1:] }, "logins aren't all there"},
		"a server unknown": {func(s *DiffSide) { s.Lab.Devices["server"] = project.LabDevice{} }, "logins aren't all there"},
		"other accounts":   {func(s *DiffSide) { s.Run.Logins.Accounts = []string{"root", "admin"} }, "so they can't be compared"},
		"another ordinary": {func(s *DiffSide) { s.Run.Logins.Ordinary = "deploy" }, "so they can't be compared"},
		"a login twice":    {func(s *DiffSide) { s.Run.Logins.Cells[1] = s.Run.Logins.Cells[0] }, "n0 -> server as root has two results"},
	} {
		for _, which := range []string{"the base's", "this version's"} {
			base, now := loginSide("as", "sa"), loginSide("as", "sa")
			if which == "the base's" {
				c.spoil(&base)
			} else {
				c.spoil(&now)
			}
			if d, err := NewDiff(base, now); d != nil || err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(c.want, "all there") && !strings.Contains(err.Error(), which) {
				t.Errorf("%s, %s: %+v, %v", which, name, d, err)
			}
		}
	}
}

func TestDiffLoginsJSON(t *testing.T) {
	base, now := loginSide("s", "a"), loginSide("a", "u")
	base.Run.Logins.Ordinary, now.Run.Logins.Ordinary = "deploy", "deploy"
	d := diff(t, base, now)
	got, err := json.Marshal(d.Logins)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"title":"1 SSH login opens, 0 close, 0 unchanged, 1 couldn't be compared",
"accounts":["root","deploy"],"ordinary":"deploy",
"summary":{"opens":1,"closes":0,"unchanged":0,"notCompared":1,"onlyBase":0,"onlyNow":0,"checkDropped":0,"checkAdded":0},
"cells":[
{"from":"n0","to":"server","login":"root","change":"opens",
"base":{"from":"n0","to":"server","login":"root","state":"denied","stoppedAt":"ssh","reason":"why"},
"now":{"from":"n0","to":"server","login":"root","state":"accepted","reason":"why"}},
{"from":"n0","to":"server","login":"deploy","change":"not-compared",
"base":{"from":"n0","to":"server","login":"deploy","state":"accepted","reason":"why"},
"now":{"from":"n0","to":"server","login":"deploy","state":"UNKNOWN","reason":"why"}}]}`
	if string(got) != strings.ReplaceAll(want, "\n", "") {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	var whole bytes.Buffer
	if err := WriteDiffJSON(&whole, d); err != nil {
		t.Fatal(err)
	}
	var back Diff
	if err := json.Unmarshal(whole.Bytes(), &back); err != nil || !reflect.DeepEqual(back.Logins.Summary, d.Logins.Summary) || strings.Contains(d.Title, "SSH") {
		t.Errorf("%v\n%s", err, whole.String())
	}
}

func TestMarkdownDiffLogins(t *testing.T) {
	opened, closed := side([]string{"a", "b tcp:80"}, "a>b:80 open"), side([]string{"a", "b tcp:80"}, "a>b:80 closed")
	with := func(s DiffSide, root, deploy string) DiffSide {
		l := loginSide(root, deploy)
		l.Run.Matrix = s.Run.Matrix
		return l
	}
	for _, c := range []struct {
		base, now DiffSide
		heading   string
	}{
		{with(closed, "s", "s"), with(opened, "a", "a"), "this change opens 1 path and 2 SSH logins"},
		{with(opened, "s", "s"), with(opened, "a", "s"), "this change opens 1 SSH login"},
		{with(opened, "s", "s"), with(opened, "aa", "sa"), "this change opens 1 SSH login"}, // and two that only it has
		{with(closed, "s", "s"), with(opened, "s", "s"), "this change opens 1 path"},
		{with(opened, "s", "s"), with(opened, "c", "s"), "this change opens 1 SSH login"},
		{with(opened, "c", "s"), with(opened, "a", "s"), "this change drops the check on 1 SSH login"},
		{with(closed, "cc", "ss"), with(opened, "aa", "as"), "this change opens 1 path and 1 SSH login, and drops the check on 2 SSH logins"},
		{with(opened, "a", "s"), with(opened, "c", "s"), "what this change opens or closes"}, // it only gains one
		{with(opened, "s", "a"), with(opened, "u", "s"), "what this change opens or closes"},
		{with(opened, "", ""), with(opened, "a", "a"), "what this change opens or closes"}, // only in one version
	} {
		page := diffPage(t, diff(t, c.base, c.now))
		in := checkPage(t, page)
		if !strings.HasPrefix(page, "## tailsuite: "+c.heading+"\n") {
			t.Errorf("the page starts %.90q, want %q", page, c.heading)
		}
		if !strings.Contains(in, "The accounts of these logins: root, deploy.\n") ||
			!strings.Contains(page, "with their `listen:` ports and SSH servers, are checked. A change that opens any other port, or a login on a device without `ssh: true`, isn't seen here.\n") || strings.Contains(page, "#173") {
			t.Errorf("%s:\n%s", c.heading, page)
		}
	}
}

// However long a diff is, its page keeps both titles, what opens, the accounts and the
// warnings. What closes, or couldn't be compared, goes first, and the page says so.
func TestALongDiffKeepsWhatOpensAndItsWarnings(t *testing.T) {
	const many = 9000
	paths := func(c Change, state, was CellState) (out []DiffPath) {
		for i := range many {
			out = append(out, DiffPath{From: fmt.Sprintf("device-%d", i), To: "db", Protocol: "tcp", Port: 5432, Change: c, Base: &CellResult{State: was}, Now: &CellResult{State: state}})
		}
		return out
	}
	logins := func(c Change, base, now LoginResult) (out []DiffLogin) {
		for i := range many {
			base := base
			base.Reason = fmt.Sprintf("because %d", i) // one group each, which no cap shortens
			out = append(out, DiffLogin{From: fmt.Sprintf("device-%d", i), To: "server", Login: "root", Change: c, Base: &base, Now: &now})
		}
		return out
	}
	in, out, unknown := LoginResult{State: LoginAccepted}, LoginResult{State: LoginDenied, StoppedAt: stoppedAtSSH}, LoginResult{State: LoginUnknown}
	onePath := DiffPath{From: "laptop", To: "db", Protocol: "tcp", Port: 22, AdminPort: "SSH", Change: ChangeOpens, Base: &CellResult{State: CellClosed}, Now: &CellResult{State: CellOpen}}
	oneLogin := DiffLogin{From: "laptop", To: "server", Login: "root", Change: ChangeOpens, Base: &out, Now: &in}
	for name, c := range map[string]struct {
		paths  []DiffPath
		logins []DiffLogin
		gap    bool // something is cut before a line that stays
	}{
		"paths that close":                   {append(paths(ChangeCloses, CellClosed, CellOpen), onePath), []DiffLogin{oneLogin}, true},
		"logins that close":                  {[]DiffPath{onePath}, append(logins(ChangeCloses, in, out), oneLogin), true},
		"logins that couldn't be compared":   {[]DiffPath{onePath}, append(logins(ChangeNotCompared, unknown, in), oneLogin), false},
		"paths that open, more than can fit": {append([]DiffPath{onePath}, paths(ChangeOpens, CellOpen, CellClosed)...), []DiffLogin{oneLogin}, true},
		"logins that open, more than fit":    {[]DiffPath{onePath}, append([]DiffLogin{oneLogin}, logins(ChangeOpens, out, in)...), true},
	} {
		d := &Diff{Title: "TITLE OF THE PATHS", Paths: c.paths, Summary: DiffSummary{Opens: 1}, Warnings: []string{lansNotCompared, exitsNotCompared},
			Logins: &LoginDiff{Title: "TITLE OF THE LOGINS", Accounts: []string{"root"}, Summary: &LoginDiffSummary{DiffSummary: DiffSummary{Opens: 1}}, Cells: c.logins}}
		page := diffPage(t, d)
		if len(page) > markdownLimit || len(page) < markdownLimit*9/10 {
			t.Errorf("%s: %d bytes", name, len(page))
		}
		for _, want := range []string{"TITLE OF THE PATHS\n", "  OPENS   laptop -&gt; db on TCP 22 (admin port: SSH)\n", "\n\nTITLE OF THE LOGINS\n", "  OPENS   laptop -&gt; server as root\n",
			"\nThe accounts of these logins: root.\n", "\nThey&#39;re the lab&#39;s own, ", "**This page is cut: ", lansNotCompared + " " + exitsNotCompared} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: the page lacks %q", name, want)
			}
		}
		if got := strings.Contains(page, " lines are cut here)\n"); got != c.gap {
			t.Errorf("%s: says where it's cut: %t", name, got)
		}
		// What's shown and what's cut are all there is.
		var text bytes.Buffer
		if err := WriteDiffText(&text, d); err != nil {
			t.Fatal(err)
		}
		pre := page[strings.Index(page, "<pre>\n")+6 : strings.Index(page, "</pre>")]
		shown := strings.Count(pre, "\n") - strings.Count(pre, " cut here)\n")
		if want := fmt.Sprintf("**This page is cut: %d more lines are", strings.Count(text.String(), "\n")-shown); !strings.Contains(page, want) {
			t.Errorf("%s: the page doesn't say %q: %s", name, want, page[len(page)-500:])
		}
	}
}

// What the planner plans for a lab is what the diff asks of its table.
func TestAPlannedTableIsWhole(t *testing.T) {
	p := loadTemplate(t, "wide-open", nil)
	for _, name := range []string{"server", "db"} {
		d := p.Lab.Devices[name]
		d.SSH = true
		p.Lab.Devices[name] = d
	}
	caps, low := lowered(t, p)[headscale.Name]()
	planned := suite.BuildLogins(p, caps, low, suite.Options{}, []string{"admin"})
	s := DiffSide{Lab: p.Lab, Run: RefuseAll("headscale", "0", suite.Options{}, nil, suite.BuildMatrix(p, caps, low, suite.Options{}), planned, nil, "synthetic")}
	d := diff(t, s, s)
	if want := (LoginDiffSummary{DiffSummary: DiffSummary{NotCompared: 18}}); *d.Logins.Summary != want || !slices.Equal(d.Logins.Accounts, []string{"root", suite.OrdinaryAccount, "admin"}) {
		t.Errorf("%+v, as %q", *d.Logins.Summary, d.Logins.Accounts)
	}
}
