package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// What TestSSHForms asks Tailscale's API, and how, without the tailscale tag so that
// every pull request tests it. It's asked once, after an approval, so one refusal must
// never hide another answer.

const (
	formsBound = 5 * time.Minute // the most that TestSSHForms may take
	// savesApart is the least time between two saves. Tailscale gives no limit for its
	// API's requests (its API's reference, read 2026-12-30). About 70 checks of a
	// policy in 2 s have gone well (the branch run of 2026-12-29).
	savesApart = 250 * time.Millisecond
)

// answer is what the API made of a policy.
type answer struct {
	saved bool
	// refused is its reason for a refusal.
	refused string
	// none is why there's no answer, when there isn't one.
	none string
}

func (a answer) String() string {
	switch {
	case a.saved:
		return "saved"
	case a.none != "":
		return "no answer: " + a.none
	}
	return "refused: " + a.refused
}

func (a answer) kind() string {
	kind, _, _ := strings.Cut(a.String(), ":")
	return kind
}

// asker saves policies one after another, each at most once if it's answered.
type asker struct {
	save    func(ctx context.Context, pol []byte) error
	answers map[string]answer
	saves   int
	last    time.Time
	// missed says that a policy got no answer, until somebody resets it.
	missed bool
}

func newAsker(client *TailnetAPI) *asker {
	return &asker{save: client.SetPolicy, answers: map[string]answer{}}
}

// ask saves a policy. It tries again only when the API says that it's asked too often.
// A policy that gets no answer for another reason can be asked about after the others,
// so that it doesn't use up their time.
func (a *asker) ask(ctx context.Context, pol []byte) (got answer) {
	if got, ok := a.answers[string(pol)]; ok {
		return got
	}
	defer func() { a.missed = a.missed || got.none != "" }()
	for wait := 5 * time.Second; ; wait *= 2 {
		if !sleep(ctx, time.Until(a.last.Add(savesApart))) {
			return answer{none: "no time was left to ask"}
		}
		a.last = time.Now()
		a.saves++
		actx, cancel := context.WithTimeout(ctx, attemptBound)
		err := a.save(actx, pol)
		cancel()
		var ae *APIError
		switch {
		case err == nil:
			a.answers[string(pol)] = answer{saved: true}
		case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests && wait <= 40*time.Second && sleep(ctx, wait):
			continue
		case ae != nil && (ae.Status == http.StatusBadRequest || ae.Status == http.StatusUnprocessableEntity):
			a.answers[string(pol)] = answer{refused: said(ae)}
		default: // nothing about the policy
			return answer{none: said(err)}
		}
		return a.answers[string(pol)]
	}
}

// sleep says whether the context outlived the wait.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(max(d, 0)):
		return ctx.Err() == nil
	}
}

// askSSHForms asks about every copy and every question, and logs each answer. What got
// no answer is asked about once more, after the rest. It returns what's wrong: each
// copy that the API doesn't take.
func askSSHForms(ctx context.Context, t *testing.T, client *TailnetAPI, logf func(format string, args ...any)) (problems []string) {
	t.Helper()
	a, base := newAsker(client), plainCopy(t)
	count := map[string]int{}
	somebody := standIns[0]
	about := func(q question) func() (string, bool) {
		return func() (string, bool) {
			got, line := a.about(ctx, t, base, q, somebody)
			count["questions "+got.kind()]++
			return line, true
		}
	}
	var asks []func() (line string, ok bool)
	for _, q := range nextShapes() {
		asks = append(asks, about(q))
	}
	for _, c := range sshCopies(t) {
		asks = append(asks, func() (string, bool) {
			got, line := a.copy(ctx, t, c)
			count["copies "+got.kind()]++
			return line, got.saved
		})
	}
	asks = append(asks, func() (line string, ok bool) {
		somebody, line = a.somebody(ctx, t, base)
		return line, true
	})
	for _, q := range questions(t) {
		asks = append(asks, about(q))
	}
	for last := false; len(asks) > 0; last = true {
		var again []func() (string, bool)
		for _, ask := range asks {
			a.missed = false
			before := maps.Clone(count)
			line, ok := ask()
			if a.missed && !last {
				again, count = append(again, ask), before
				continue
			}
			logf("%s", line)
			if !ok {
				problems = append(problems, line)
			}
		}
		asks = again
	}
	for _, name := range slices.Sorted(maps.Keys(notAsked)) {
		logf("%s: not asked, since %s", name, notAsked[name])
	}
	logf("%d saves gave these answers: %v", a.saves, count)
	return problems
}

// copy asks about one of the engine's copies. If the API refuses it, that may be for
// the SSH markers, which every copy has, so it's asked without them. If that's refused
// too, it's asked without any ssh rule, and with each name that its rule lists alone.
func (a *asker) copy(ctx context.Context, t *testing.T, c namedCopy) (answer, string) {
	t.Helper()
	got := a.ask(ctx, c.policy)
	line := fmt.Sprintf("the copy for %s: %s", c.name, got)
	if got.refused != "" {
		without := a.ask(ctx, c.unmarked)
		line += "; without the SSH markers: " + without.String()
		if without.refused != "" {
			line += "; with no ssh rule: " + a.ask(ctx, c.bare).String()
			for _, one := range c.alone(t) {
				line += "; with " + one.name + ": " + a.ask(ctx, one.policy).String()
			}
		}
	}
	return got, line + "; its rules: " + c.rules
}

// question is one or more ssh rules that no copy holds, for the API to judge as
// they're written here. SOMEBODY is a source that stands for a user.
type question struct{ name, rules string }

// about asks a question. A refusal is about its rules only if the API takes the
// nearest rule that it's known to save, in the same policy.
func (a *asker) about(ctx context.Context, t *testing.T, base []byte, q question, somebody string) (answer, string) {
	t.Helper()
	as := func(rules string) string { return strings.ReplaceAll(rules, "SOMEBODY", somebody) }
	rules := as(q.rules)
	got := a.ask(ctx, withRules(t, base, rules, rules))
	line := got.String()
	if got.refused != "" {
		plain := as(nearest(q.rules))
		switch control := a.ask(ctx, withRules(t, base, rules, plain)); {
		case control.saved:
			if why := unlessFor[q.name]; why != "" {
				line += ". Or that's because " + why
			}
		case control.none != "":
			line += ". That may not be about the rule: its control, " + plain + ", got no answer: " + control.none
		default:
			line = "no answer: the API refuses it (" + got.refused + "), and in the same policy " + plain + " too: " + control.refused
			got = answer{none: "its control is refused"}
		}
	}
	return got, q.name + ": " + line + "; asked: " + rules
}

// nearest is the rule that a question's control has: from the same source where
// that stands for a user, like it in what the docs tie to a user, and otherwise plain.
// The API is known to save each (0065).
func nearest(rules string) string {
	action, dst := "accept", "tag:prod"
	switch {
	case !strings.Contains(rules, "SOMEBODY"):
		return `{"action": "accept", "src": ["tag:prod"], "dst": ["tag:db"], "users": ["root"]}`
	case strings.Contains(rules, `"check"`):
		action = "check"
	case strings.Contains(rules, "autogroup:self"):
		dst = "autogroup:self"
	}
	return `{"action": "` + action + `", "src": ["SOMEBODY"], "dst": ["` + dst + `"], "users": ["root"]}`
}

// standIns can stand for a user, who can't be named in a tailnet without users. The
// API is known to save the first as a source, with a check too, and the second when
// the group is empty. The third is what the engine's copy has.
var standIns = []string{"autogroup:member", "group:eng", TagForUser("alice@example.com")}

// somebody is the first stand-in that the API takes as a source.
func (a *asker) somebody(ctx context.Context, t *testing.T, base []byte) (who, line string) {
	t.Helper()
	line = "stands for a user:"
	for _, who := range standIns {
		rule := strings.ReplaceAll(nearest("SOMEBODY"), "SOMEBODY", who)
		got := a.ask(ctx, withRules(t, base, rule, rule))
		line += " " + who + " is " + got.String() + "."
		if got.saved {
			return who, line
		}
	}
	return standIns[0], line
}

// nextShapes are asked before anything else. The first is a marker for the SSH policy
// that isn't from a tag to that same tag, in case the API refuses the engine's. In
// headscale's recordings of the API, autogroup:tagged is saved as a source, and the
// server is among the compiled ones (0067). The second is whether a copy could keep a check.
func nextShapes() []question {
	var marker []string
	for _, d := range sshlogins.Plan().Devices {
		if d.SSH {
			marker = append(marker, fmt.Sprintf(`{"action": "accept", "src": ["autogroup:tagged"], "dst": [%q], "users": [%q]}`, tagsFor(d)[0], engine.SSHMarkerLogin(copyPort)))
		}
	}
	return []question{
		{"an SSH marker from autogroup:tagged to each server's tag", strings.Join(marker, ", ")},
		{"a check from a tag", `{"action": "check", "src": ["tag:prod"], "dst": ["tag:db"], "users": ["root"]}`},
	}
}

// notAsked are the forms that nobody has asked the API about, and that a tailnet
// without users can't answer.
var notAsked = map[string]string{
	"another user as a destination":     "the tailnet has no users, and two tags would be another question",
	"one of two users as a destination": "the tailnet has no users, and two tags would be another question",
}

// unlessFor is what else a refusal could be for.
var unlessFor = map[string]string{
	"a group in an identity provider":   "the tailnet has no identity provider",
	"a name with a prefix nobody knows": "the tailnet has no Service with that name",
	"a Service as a destination":        "the tailnet has no Service with that name",
}

// questions are the forms that nobody is known to have asked the API about, and that
// no copy holds as they're written.
func questions(t *testing.T) []question {
	t.Helper()
	var out []question
	for _, f := range sshforms.Forms() {
		if f.Saved || f.Rejected || notAsked[f.Name] != "" || aCopyAsks(t, f) {
			continue
		}
		out = append(out, question{f.Name, strings.ReplaceAll(f.Rule, "alice@example.com", "SOMEBODY")})
	}
	return out
}

// aCopyAsks says whether the engine's copy holds a form's rule with every field that
// it has, so that asking about the copy is asking about it. A copy leaves out a posture
// and a recorder.
func aCopyAsks(t *testing.T, f sshforms.Form) bool {
	t.Helper()
	if f.Refused() || f.Tailscale != "" {
		return false
	}
	low, err := sshCopy(string(sshforms.Policy(f.Rule)))
	if err != nil {
		t.Fatalf("%s: %v", f.Name, err)
	}
	fields := func(rule []byte) []string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal(rule, &r); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		return slices.Sorted(maps.Keys(r))
	}
	return slices.Equal(fields(sshRules(t, low.Policy)[0]), fields([]byte(f.Rule)))
}

// plainCopy is the engine's copy of the forms' policy, with no ssh rule.
func plainCopy(t *testing.T) []byte {
	t.Helper()
	low, err := sshCopy(string(sshforms.Policy()))
	if err != nil {
		t.Fatal(err)
	}
	return low.Policy
}

// definitions are what a policy says of the names that the questions use. The engine's
// copy defines none of them. An empty group is enough, and it's all that a tailnet
// without users can have: the API is known to save one.
var definitions = []struct{ section, name, value string }{
	{"groups", "group:eng", `[]`},
	{"groups", "group:22", `[]`},
	{"ipsets", "ipset:office", `["add 192.0.2.0/24"]`},
	{"ipsets", "ipset:22", `["add 192.0.2.0/24"]`},
	{"postures", "posture:mac", `["node:os == 'macos'"]`},
	{"tagOwners", "tag:22", `[]`},
}

// withRules is the base with some ssh rules, and with a definition for each name in
// names, which are rules too.
func withRules(t *testing.T, base []byte, names, rules string) []byte {
	t.Helper()
	f, err := policy.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	var ops []engine.PatchOp
	made := map[string]bool{}
	for _, d := range definitions {
		// With a space after it or a port, it's still the name to define.
		if !strings.Contains(names, `"`+d.name+`"`) && !strings.Contains(names, `"`+d.name+` "`) && !strings.Contains(names, `"`+d.name+`:`) {
			continue
		}
		if _, has := f.FilePointer("/" + d.section); !has && !made[d.section] {
			ops = append(ops, engine.PatchOp{Op: "add", Path: "/" + d.section, Value: json.RawMessage("{}")})
			made[d.section] = true
		}
		ops = append(ops, engine.PatchOp{Op: "add", Path: "/" + d.section + "/" + d.name, Value: json.RawMessage(d.value)})
	}
	pol, err := engine.ApplyPatch(base, append(ops, engine.PatchOp{Op: "add", Path: "/ssh", Value: json.RawMessage("[" + rules + "]")}))
	if err != nil {
		t.Fatalf("%s: %v", rules, err)
	}
	return pol
}

// asked is a run of askSSHForms against a scripted API.
type asked struct {
	lines, problems []string
	saves           int
	took            time.Duration
}

// line is the one that starts so.
func (a asked) line(t *testing.T, start string) string {
	t.Helper()
	i := slices.IndexFunc(a.lines, func(l string) bool { return strings.HasPrefix(l, start+": ") })
	if i < 0 {
		t.Fatalf("no line for %s", start)
	}
	return a.lines[i]
}

// asking runs askSSHForms with an API that answers as decide says.
func asking(t *testing.T, decide func(pol policy.Policy, raw string) string) (out asked) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), formsBound)
		defer cancel()
		client := deciding(t, func(raw []byte) string {
			out.saves++
			f, err := policy.Parse(raw)
			if err != nil {
				t.Errorf("a policy that can't be read: %v", err)
				return "500 "
			}
			return decide(f.Policy, string(raw))
		})
		began := time.Now()
		out.problems = askSSHForms(ctx, t, client, func(format string, args ...any) {
			out.lines = append(out.lines, fmt.Sprintf(format, args...))
		})
		out.took = time.Since(began)
	})
	return out
}

func savesAll(policy.Policy, string) string { return "200 {}" }

// toItself says whether one of the rules is from a tag to the same tag.
func toItself(rules []policy.SSHRule) bool {
	return slices.ContainsFunc(rules, func(r policy.SSHRule) bool {
		return slices.ContainsFunc(r.Src, func(src string) bool {
			return strings.HasPrefix(src, "tag:") && slices.Contains(r.Dst, src)
		})
	})
}

func noTagToItself(p policy.Policy, _ string) string {
	if toItself(p.SSH) {
		return `400 {"message": "a tag may not log in to itself"}`
	}
	return "200 {}"
}

// Every copy has the SSH markers, each from a tag to that same tag. If Tailscale's API
// refuses such a rule, the run still answers all that it asks about the others.
func TestATagToItselfHidesNothing(t *testing.T) {
	all, got := asking(t, savesAll), asking(t, noTagToItself)
	if len(all.problems) != 0 {
		t.Fatalf("problems though the API takes everything: %q", all.problems)
	}
	copies := sshCopies(t)
	if len(got.problems) != len(copies) {
		t.Errorf("%d problems, want one for each of %d copies", len(got.problems), len(copies))
	}
	answered := 0
	for _, c := range copies {
		f, err := policy.Parse(c.unmarked)
		if err != nil {
			t.Fatal(err)
		}
		want := "refused: status 400: a tag may not log in to itself; without the SSH markers: "
		if toItself(f.Policy.SSH) { // the user's own rule is one, so it's the answer
			want += "refused: status 400: a tag may not log in to itself; with no ssh rule: saved; its rules: "
		} else {
			want += "saved; its rules: "
			answered++
		}
		if line := got.line(t, "the copy for "+c.name); !strings.Contains(line, want) {
			t.Errorf("%s\nwant %s", line, want)
		}
	}
	if answered < 50 {
		t.Errorf("only %d copies got an answer of their own", answered)
	}
	next, marker := nextShapes(), engine.SSHMarkerLogin(copyPort)
	for _, q := range append(next, questions(t)...) {
		if a, b := got.line(t, q.name), all.line(t, q.name); a != b {
			t.Errorf("%s\nwithout the refusal: %s", a, b)
		}
	}
	if line := got.line(t, next[0].name); !strings.HasPrefix(line, next[0].name+": saved") ||
		!strings.Contains(line, `"src": ["autogroup:tagged"], "dst": ["tag:prod"], "users": ["`+marker+`"]`) {
		t.Errorf("the marker's next shape: %s", line)
	}
}

// No other answer hides the rest either: each changes only the lines that are about it.
func TestOneAnswerHidesNoOther(t *testing.T) {
	all := asking(t, savesAll)
	const refusal = `400 {"message": "no"}`
	uses := func(names ...string) func(string) bool {
		return func(line string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.Contains(line, n) })
		}
	}
	has := func(section string) func(policy.Policy, string) bool {
		return func(_ policy.Policy, raw string) bool { return strings.Contains(raw, `"`+section+`"`) }
	}
	from := func(who string) func(policy.Policy, string) bool {
		return func(p policy.Policy, _ string) bool {
			return slices.ContainsFunc(p.SSH, func(r policy.SSHRule) bool { return slices.Contains(r.Src, who) })
		}
	}
	oneForm := func(p policy.Policy, _ string) bool {
		return slices.ContainsFunc(p.SSH, func(r policy.SSHRule) bool { return slices.Contains(r.Users, "db_admin") })
	}
	for name, c := range map[string]struct {
		answer string
		to     func(p policy.Policy, raw string) bool
		// changes says which lines may differ from those of an API that saves all.
		changes func(line string) bool
		// wants are in the log then.
		wants []string
		// slower is the most time it may add.
		slower time.Duration
	}{
		"no posture may be defined": {refusal, has("postures"), uses("posture:mac"), []string{"no answer: the API refuses it"}, 5 * time.Second},
		"no IP set may be defined":  {refusal, has("ipsets"), uses("ipset:"), []string{"no answer: the API refuses it"}, 5 * time.Second},
		"no group may be defined":   {refusal, has("groups"), uses("group:eng", "group:22"), []string{"no answer: the API refuses it"}, 5 * time.Second},
		"autogroup:member is no source": {refusal, from("autogroup:member"), uses("group:eng", "autogroup:member"),
			[]string{"stands for a user: autogroup:member is refused: status 400: no. group:eng is saved."}, 5 * time.Second},
		"nor is an empty group": {refusal, func(p policy.Policy, raw string) bool {
			return from("autogroup:member")(p, raw) || from("group:eng")(p, raw)
		}, uses("group:eng", "autogroup:member", standIns[2]), []string{"group:eng is refused: status 400: no. " + standIns[2] + " is saved."}, 10 * time.Second},
		"one form is refused": {refusal, oneForm, uses("db_admin"), []string{"refused: status 400: no; without the SSH markers: refused: status 400: no; with no ssh rule: saved"}, 5 * time.Second},
		"one name of several": {refusal, func(p policy.Policy, _ string) bool {
			return slices.ContainsFunc(p.SSH, func(r policy.SSHRule) bool { return slices.Contains(r.Users, "a;") })
		}, uses(`"a;"`), []string{`; with only "a;" in users: refused: status 400: no`, `; with only "a," in users: saved`}, 15 * time.Second},
		"one form gets an error":  {"500 ", oneForm, uses("db_admin"), []string{"no answer: tailscale: setting the policy: status 500, with no message"}, 5 * time.Second},
		"one form gets no answer": {"hang", oneForm, uses("db_admin"), []string{"no answer: "}, 2*attemptBound + 5*time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			got := asking(t, func(p policy.Policy, raw string) string {
				if c.to(p, raw) {
					return c.answer
				}
				return "200 {}"
			})
			log := strings.Join(got.lines, "\n")
			for _, want := range c.wants {
				if !strings.Contains(log, want) {
					t.Errorf("the log lacks %q", want)
				}
			}
			for _, line := range all.lines[:len(all.lines)-1] { // but for the counts
				if !c.changes(line) && !slices.Contains(got.lines, line) {
					t.Errorf("lost: %s", line)
				}
			}
			if len(got.lines) != len(all.lines) {
				t.Errorf("%d lines, want %d", len(got.lines), len(all.lines))
			}
			if got.took > all.took+c.slower {
				t.Errorf("it took %s, and %s without that", got.took, all.took)
			}
		})
	}
}

// What got no answer is asked about once more, after the rest.
func TestNoAnswerIsAskedAgain(t *testing.T) {
	all := asking(t, savesAll)
	first := map[string]bool{}
	got := asking(t, func(_ policy.Policy, raw string) string {
		if (strings.Contains(raw, "db_admin") || strings.Contains(raw, "posture:mac")) && !first[raw] {
			first[raw] = true
			return "drop"
		}
		return "200 {}"
	})
	if len(got.problems) != 0 || len(got.lines) != len(all.lines) {
		t.Errorf("%d lines, want %d; problems: %q", len(got.lines), len(all.lines), got.problems)
	}
	for _, line := range all.lines[:len(all.lines)-1] { // but for the count of saves
		if !slices.Contains(got.lines, line) {
			t.Errorf("lost: %s", line)
		}
	}
}

// When the API says that it's asked too often, the run waits, and the answers are the
// same. When it says nothing else, the run ends in time and says what it lacks.
func TestAskedTooOften(t *testing.T) {
	all := asking(t, savesAll)
	n := 0
	got := asking(t, func(policy.Policy, string) string {
		if n++; n%50 < 3 {
			return "429 "
		}
		return "200 {}"
	})
	if last := len(all.lines) - 1; !slices.Equal(got.lines[:last], all.lines[:last]) || len(got.problems) != 0 {
		t.Errorf("the answers changed; problems: %q", got.problems)
	}
	never := asking(t, func(policy.Policy, string) string { return "429 " })
	if len(never.lines) != len(all.lines) || never.took > formsBound {
		t.Errorf("%d lines in %s, want %d", len(never.lines), never.took, len(all.lines))
	}
	if want := len(sshCopies(t)); len(never.problems) != want || !strings.Contains(never.problems[want-1], "no answer: no time was left to ask") {
		t.Errorf("%d problems, want %d, the last with no time left: %q", len(never.problems), want, never.problems)
	}
}

// The API's messages are its own text, so what identifies the tailnet, or lets
// somebody into it, is cut from them.
func TestTheFormsLogIsClean(t *testing.T) {
	const message = "T1234CNTRL's 100.64.0.7 and laptop.tail1234.ts.net: use tskey-auth-SECRET at https://login.example.com/a/SECRET"
	got := asking(t, func(p policy.Policy, _ string) string {
		if len(p.SSH) > 0 {
			return `400 {"message": "` + message + `", "more": "SECRET"}`
		}
		return "200 {}"
	})
	log := strings.Join(append(got.lines, got.problems...), "\n")
	for _, secret := range []string{"CNTRL", "100.64.0.7", "tail1234", "SECRET", "/api/v2/", "synthetic"} {
		if strings.Contains(log, secret) {
			t.Errorf("the log has %s", secret)
		}
	}
	if want := "refused: status 400: (hidden)'s (a tailnet address) and laptop.(hidden).ts.net: use tskey-[REDACTED] at https://login.example.com/(hidden)"; !strings.Contains(log, want) {
		t.Errorf("the log lacks %q", want)
	}
}

// All that's asked fits its time, with savesApart between two saves, when each takes
// the API a second, four times what a save has mostly taken (0.26 to 0.29 s).
func TestTheFormsFitTheirTime(t *testing.T) {
	for name, decide := range map[string]func(policy.Policy, string) string{
		"all saved":        savesAll,
		"no tag to itself": noTagToItself,
		"no ssh rule at all": func(p policy.Policy, _ string) string {
			return map[bool]string{true: "200 {}", false: "400 "}[len(p.SSH) == 0]
		},
		"nothing, whatsoever": func(policy.Policy, string) string { return "400 " },
	} {
		for _, each := range []time.Duration{0, 300 * time.Millisecond, time.Second} {
			got := asking(t, func(p policy.Policy, raw string) string {
				time.Sleep(each)
				return decide(p, raw)
			})
			t.Logf("%s, at %s each: %d saves in %s", name, each, got.saves, got.took)
			if got.took > formsBound-30*time.Second {
				t.Errorf("%s, at %s each: %s of %s", name, each, got.took, formsBound)
			}
			if got.took < time.Duration(got.saves-1)*time.Second/4 {
				t.Errorf("%s, at %s each: %d saves in %s, more than 4 a second", name, each, got.saves, got.took)
			}
		}
	}
}

// A question is about its rule only if the policy defines what the rule names.
func TestAQuestionsPolicyDefinesItsNames(t *testing.T) {
	const invalid, isPort = "no such name can be defined, which is the question", "the name before the port is defined, and the port is the question"
	undefined, why := map[string]bool{}, map[string]string{
		"":                           invalid,
		"tag:1 a":                    invalid,
		"group:eng:22":               isPort,
		"tag:prod:22":                isPort,
		"group:undefined":            "that it's undefined is the question",
		"tag:undefined":              "that it's undefined is the question",
		"alice":                      "a name that's nothing in the policy is the question",
		"server":                     "a device's name is the question",
		"svc:web":                    "a policy defines no Service, so the log says what else a refusal could mean",
		"group:security@example.com": "an identity provider defines it, so the log says what else a refusal could mean",
	}
	base := plainCopy(t)
	for _, q := range append(nextShapes(), questions(t)...) {
		rules := strings.ReplaceAll(q.rules, "SOMEBODY", standIns[0])
		for _, pol := range [][]byte{withRules(t, base, rules, rules), withRules(t, base, rules, strings.ReplaceAll(nearest(q.rules), "SOMEBODY", standIns[0]))} {
			f, err := policy.Parse(pol)
			if err != nil {
				t.Fatalf("%s: %v", q.name, err)
			}
			for _, r := range f.Policy.SSH {
				for _, name := range slices.Concat(r.Src, r.Dst, r.SrcPosture, r.Recorder) {
					if policy.PlainLogin(name) {
						t.Errorf("%s names a user, and the tailnet has none: %s", q.name, name)
					}
					kind, _, _ := strings.Cut(name, ":")
					section := map[string]string{"group": "groups", "tag": "tagOwners", "ipset": "ipsets", "posture": "postures", "svc": "services"}[kind]
					if section == "" && policy.KindOf(name, nil) == policy.Other && !strings.Contains(name, ":") {
						section = "hosts"
					}
					if section == "" {
						continue
					}
					if _, ok := f.FilePointer("/" + section + "/" + strings.TrimSpace(name)); !ok {
						undefined[name] = true
					}
				}
			}
		}
	}
	if got, want := slices.Sorted(maps.Keys(undefined)), slices.Sorted(maps.Keys(why)); !slices.Equal(got, want) {
		t.Errorf("the questions' policies don't define %q, want %q", got, want)
	}
}
